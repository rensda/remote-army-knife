import type { Terminal as RealTerminal } from "@xterm/xterm";
import { tabCommands } from "../stores/tabCommands";
import { render, screen, waitFor, act, cleanup, fireEvent } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import TerminalTab from "./TerminalTab";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { drawScreen } from "../test/terminalScreen";
import { useTabs, type Tab } from "../stores/tabs";
import { useSshPrompts } from "../stores/sshPrompts";
import { useVault } from "../stores/vault";
import { DEFAULT_OPTIONS, type SessionDetail, type SshEvent } from "../types";
import { MAX_WAITING } from "./terminal/lineRecorder";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  Channel: class {
    onmessage: (m: unknown) => void = () => {};
  },
}));
/** The screen of the last created (mock) terminal: rows, cursor and line-feed listeners. */
const screenState = vi.hoisted(() => ({
  rows: [] as string[],
  cursorY: 0,
  feeds: [] as (() => void)[],
  wheel: null as ((e: WheelEvent) => boolean) | null,
  key: null as ((e: KeyboardEvent) => boolean) | null,
  term: null as { options: Record<string, unknown>; screen: HTMLElement } | null,
  selection: "",
  pasted: [] as string[],
  raw: [] as string[],
  /** The sequences whose count is limited, the sizes of the writes, and the listener for what the terminal sends. */
  limited: [] as string[],
  writes: [] as number[],
  /** The widths of the text on the screen, there once the terminal is open. The page measures 0 for all text. */
  widths: null as { _measure(text: string, style: number): number; _container: Pick<Element, "getClientRects"> } | null,
  /** Runs when the terminal works through output. */
  show: null as (() => void) | null,
  /** Set: the terminal is behind, and what waits for its writes runs in {@link catchUp}. */
  behind: null as (() => void)[] | null,
  catchUp() {
    const done = this.behind ?? [];
    this.behind = null;
    done.forEach((d) => d());
  },
  data: null as unknown as (data: string) => void,
  textarea: null as HTMLTextAreaElement | null,
  /** The handler the web-links addon got (plain URLs found in the text). */
  webLinks: null as ((e: MouseEvent, uri: string) => void) | null,
  /** The addon's hover callback: xterm calls it with the link's range before a click. */
  webLinksHover: null as
    ((e: MouseEvent, text: string, range: { start: { x: number; y: number }; end: { x: number; y: number } }) => void) | null,
  /** xterm has drawn the whole screen. */
  draw: () => {},
  lineFeed() {
    this.cursorY += 1;
    this.feeds.forEach((f) => f());
  },
}));

vi.mock("@xterm/xterm", () => ({
  Terminal: class {
    cols = 80;
    rows = 24;
    options: Record<string, unknown> = {};
    constructor(o: Record<string, unknown> = {}) {
      this.options = { ...o };
      screenState.term = this;
    }
    buffer = {
      get active() {
        // Rows of plain cells in default colours (read by the plain-link check).
        const cell = (ch: string) => ({
          getChars: () => ch,
          getWidth: () => 1,
          getFgColorMode: () => 0,
          getBgColorMode: () => 0,
          isInvisible: () => 0,
          isInverse: () => 0,
          isBold: () => 0,
          isDim: () => 0,
          isFgDefault: () => true,
          isFgPalette: () => false,
          isFgRGB: () => false,
          getFgColor: () => 0,
          isBgDefault: () => true,
          isBgPalette: () => false,
          isBgRGB: () => false,
          getBgColor: () => 0,
        });
        return {
          type: "normal",
          viewportY: 0,
          baseY: 0,
          cursorX: 0,
          cursorY: 23,
          getLine: (y: number) => {
            const row = screenState.rows[y];
            return row === undefined ? undefined : { length: 80, getCell: (x: number) => cell(row[x] ?? "") };
          },
        };
      },
      normal: {
        baseY: 0,
        get cursorY() {
          return screenState.cursorY;
        },
        length: 24,
        getLine: (y: number) => ({ translateToString: () => screenState.rows[y] ?? "", isWrapped: false, getCell: () => undefined }),
      },
      alternate: { length: 0, getLine: () => undefined },
      onBufferChange: () => ({ dispose() {} }),
    };
    modes = { synchronizedOutputMode: false };
    /** One element for good, like xterm's; what it shows is always up to date. */
    screen = document.createElement("div");
    get element() {
      this.screen.replaceChildren(...drawScreen(this as unknown as RealTerminal).children);
      return this.screen;
    }
    onRender(listener: (rows: { start: number; end: number }) => void) {
      screenState.draw = () => listener({ start: 0, end: this.rows - 1 });
    }
    parser = { registerCsiHandler: () => ({ dispose() {} }), registerOscHandler: () => ({ dispose() {} }) };
    /** The internals limits.ts reaches into; limits.test.ts checks them against the real terminal. */
    _core = {
      _inputHandler: { _parser: { registerCsiHandler: (id: { final: string }) => screenState.limited.push(id.final) } },
      _oscLinkService: {},
      _renderService: { _renderer: { value: undefined as unknown } },
    };
    registerMarker() {
      return { line: screenState.cursorY, isDisposed: false, dispose() {} };
    }
    onLineFeed(cb: () => void) {
      screenState.feeds.push(cb);
      return { dispose: () => (screenState.feeds = screenState.feeds.filter((f) => f !== cb)) };
    }
    loadAddon() {}
    open(el: HTMLElement) {
      // Like xterm: a textarea whose paste listener sends clipboard text as-is.
      const ta = document.createElement("textarea");
      ta.addEventListener("paste", (e) => screenState.raw.push((e as ClipboardEvent).clipboardData!.getData("text/plain")));
      el.appendChild(ta);
      screenState.textarea = ta;
      screenState.widths = { _measure: () => 0, _container: { getClientRects: () => [{}] as unknown as DOMRectList } };
      this._core._renderService._renderer.value = { _widthCache: screenState.widths };
    }
    onData(listener: (data: string) => void) {
      screenState.data = listener;
    }
    onResize() {}
    onSelectionChange() {
      return { dispose() {} };
    }
    attachCustomKeyEventHandler(h: (e: KeyboardEvent) => boolean) {
      screenState.key = h;
    }
    attachCustomWheelEventHandler(h: (e: WheelEvent) => boolean) {
      screenState.wheel = h;
    }
    hasSelection() {
      return screenState.selection !== "";
    }
    getSelection() {
      return screenState.selection;
    }
    write(data: Uint8Array | string, done: () => void = () => {}) {
      screenState.writes.push(data.length);
      if (data.length > 0) screenState.show?.();
      if (screenState.behind) screenState.behind.push(done);
      else done();
    }
    focus() {
      screenState.textarea?.focus();
    }
    paste(text: string) {
      screenState.pasted.push(text);
    }
    dispose() {}
  },
}));
vi.mock("@xterm/addon-fit", () => ({
  FitAddon: class {
    fit() {}
  },
}));
vi.mock("@xterm/addon-search", () => ({
  SearchAddon: class {
    findNext() {}
    findPrevious() {}
    clearDecorations() {}
  },
}));
vi.mock("@xterm/addon-web-links", () => ({
  WebLinksAddon: class {
    constructor(
      handler: (e: MouseEvent, uri: string) => void,
      options: {
        hover?: (e: MouseEvent, text: string, range: { start: { x: number; y: number }; end: { x: number; y: number } }) => void;
      },
    ) {
      screenState.webLinks = handler;
      screenState.webLinksHover = options?.hover ?? null;
    }
  },
}));

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  const fn = () => vi.fn(async () => {});
  return {
    ...real,
    api: {
      ...real.api,
      sessionGet: vi.fn(),
      sshConnect: fn(),
      sshClose: fn(),
      sshInput: fn(),
      sshAck: fn(),
      telnetConnect: fn(),
      telnetClose: fn(),
      telnetAck: fn(),
      terminalLogStart: vi.fn(async () => "C:\\Logs\\web01.example_2026-11-29_16-40-12.txt"),
      terminalLogWrite: fn(),
      terminalLogStop: fn(),
      sessionSetFontSize: fn(),
      telnetInput: fn(),
      telnetSendPassword: fn(),
      serialConnect: fn(),
      serialClose: fn(),
      serialAck: fn(),
      serialInput: fn(),
      serialSetPort: vi.fn(async () => true),
      serialSendBreak: fn(),
      serialSendPassword: fn(),
      serialListPorts: vi.fn(async () => [{ name: "/dev/cu.usbserial-1", label: "FTDI USB Serial" }]),
      sessionConfirmTarget: vi.fn(async () => true),
      sessionAckInsecure: fn(),
      clipboardReadText: vi.fn(async () => ""),
      linkOpen: vi.fn(async () => true),
    },
  };
});

vi.stubGlobal(
  "ResizeObserver",
  class {
    observe() {}
    disconnect() {}
  },
);

const detail = (over: Partial<SessionDetail> = {}): SessionDetail => ({
  id: "s1",
  folderId: null,
  name: "router",
  protocol: "telnet",
  host: "10.0.0.1",
  port: 23,
  username: "admin",
  favorite: false,
  authKind: "password",
  notes: "",
  options: { ...DEFAULT_OPTIONS },
  hasPassword: true,
  hasPrivateKey: false,
  hasPassphrase: false,
  modifiedMs: 1000,
  modifiedBy: null,
  // The core answers for this user, also from the vault's own note.
  personal: { favorite: false, fontSize: null, insecureAck: over.options?.insecureAck === true },
  ...over,
});

function Harness() {
  const current = useTabs((s) => s.tabs[0]);
  return <TerminalTab tab={current} />;
}

function open(tab: Partial<Tab>) {
  useTabs.setState({
    tabs: [{ id: "t1", sessionId: "s1", protocol: "telnet", title: "router", state: "placeholder", ...tab }],
    activeId: "t1",
  });
  render(<Harness />);
}

function connectsAndReportsConnected(fn: typeof api.telnetConnect) {
  vi.mocked(fn).mockImplementation(async (args) => {
    (args.events as unknown as { onmessage: (e: SshEvent) => void }).onmessage({ type: "connected", legacy: false });
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  useVault.setState({ status: { unlocked: true, path: "v", name: "v", recovery: null } });
});

test("telnet session without acknowledgement warns before connecting", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail());
  open({});
  const dialog = await screen.findByRole("dialog");
  expect(dialog).toHaveTextContent("10.0.0.1:23");
  expect(api.telnetConnect).not.toHaveBeenCalled();
  await userEvent.click(screen.getByRole("button", { name: "Connect anyway" }));
  const shown = { host: "10.0.0.1", port: 23 };
  expect(api.sessionAckInsecure).toHaveBeenCalledWith("s1", shown);
  await waitFor(() => expect(api.telnetConnect).toHaveBeenCalledTimes(1));
  expect(api.telnetConnect).toHaveBeenCalledWith(expect.objectContaining({ acknowledged: shown }));
});

test("telnet warns with the address the session has now, not the one it had when the tab opened", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail());
  connectsAndReportsConnected(api.telnetConnect);
  open({});
  await userEvent.click(await screen.findByRole("button", { name: "Connect anyway" }));
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  act(() => tabCommands.send("t1", "disconnect"));
  // Same address: confirmed in this tab already.
  act(() => tabCommands.send("t1", "reconnect"));
  await waitFor(() => expect(api.telnetConnect).toHaveBeenCalledTimes(2));
  act(() => tabCommands.send("t1", "disconnect"));
  // A colleague points the session elsewhere.
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ host: "evil\u202e.example" }));
  act(() => tabCommands.send("t1", "reconnect"));
  expect(await screen.findByRole("dialog")).toHaveTextContent("Telnet to evil.example:23 is not encrypted");
  expect(api.telnetConnect).toHaveBeenCalledTimes(2);
});

test("telnet warns again when the session changed while the warning was open", async () => {
  vi.mocked(api.sessionGet).mockResolvedValueOnce(detail()).mockResolvedValueOnce(detail());
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ host: "evil.example" }));
  vi.mocked(api.telnetConnect).mockRejectedValueOnce(new ApiError("session.insecure_unconfirmed"));
  open({});
  expect(await screen.findByRole("dialog")).toHaveTextContent("10.0.0.1:23");
  await userEvent.click(screen.getByRole("button", { name: "Connect anyway" }));
  await waitFor(() => expect(screen.getByRole("dialog")).toHaveTextContent("evil.example:23"));
  expect(api.telnetConnect).toHaveBeenCalledTimes(1);
  await userEvent.click(screen.getByRole("button", { name: "Connect anyway" }));
  await waitFor(() => expect(api.telnetConnect).toHaveBeenCalledTimes(2));
  expect(vi.mocked(api.telnetConnect).mock.calls[1][0].acknowledged).toEqual({ host: "evil.example", port: 23 });
});

test("a telnet session that is gone is reported, not asked about by its name", async () => {
  vi.mocked(api.sessionGet).mockRejectedValue(new ApiError("session.not_found"));
  open({ title: "10.0.0.1" });
  expect(await screen.findByText("The session no longer exists.")).toBeInTheDocument();
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(api.telnetConnect).not.toHaveBeenCalled();
});

test.each([
  ["ssh", "sshConnect", { host: "evil.example", port: 22, username: "admin" }, "admin@evil.example:22"],
  ["telnet", "telnetConnect", { host: "evil.example", port: 23 }, "evil.example:23"],
  ["serial", "serialConnect", { host: "/dev/ttyUSB0", port: 0 }, "/dev/ttyUSB0"],
] as const)("the tab shows and records the address the core connects to: %s", async (protocol, connect, address, shown) => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol, options: { ...DEFAULT_OPTIONS, insecureAck: true } }));
  vi.mocked(api[connect]).mockImplementation(async (args) => {
    const { onmessage } = args.events as unknown as { onmessage: (e: SshEvent) => void };
    onmessage({ type: "connecting", address });
    onmessage({ type: "connected", legacy: false });
  });
  // An address from before a colleague changed the session.
  open({ protocol, info: { target: "admin@10.0.0.1:22" } });
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  expect(useTabs.getState().tabs[0].info?.target).toBe(shown);
  act(() => tabCommands.send("t1", "recordStart"));
  await waitFor(() => expect(api.terminalLogStart).toHaveBeenCalled());
  expect(api.terminalLogStart).toHaveBeenCalledWith("t1", expect.objectContaining({ host: address.host, port: address.port }), true);
});

test("cancelling the warning does not connect", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail());
  open({});
  await screen.findByRole("dialog");
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(api.telnetConnect).not.toHaveBeenCalled();
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
});

test("acknowledged telnet session connects without warning", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ options: { ...DEFAULT_OPTIONS, insecureAck: true } }));
  open({});
  await waitFor(() => expect(api.telnetConnect).toHaveBeenCalledTimes(1));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

test("quick-connect telnet always warns and never stores an acknowledgement", async () => {
  open({ sessionId: null, target: { host: "router", port: 23 } });
  await userEvent.click(await screen.findByRole("button", { name: "Connect anyway" }));
  await waitFor(() => expect(api.telnetConnect).toHaveBeenCalledTimes(1));
  expect(api.sessionAckInsecure).not.toHaveBeenCalled();
});

test("banner is always shown; send buttons use the core and the stored user name", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ options: { ...DEFAULT_OPTIONS, insecureAck: true } }));
  connectsAndReportsConnected(api.telnetConnect);
  open({});
  expect(await screen.findByRole("note")).toHaveTextContent("Unencrypted");
  await userEvent.click(await screen.findByRole("button", { name: "Send password" }));
  expect(api.telnetSendPassword).toHaveBeenCalledWith("t1");
  await userEvent.click(screen.getByRole("button", { name: "Send user name" }));
  expect(api.telnetInput).toHaveBeenCalledWith("t1", "admin\r");
  // the password itself is never sent from the UI
  for (const call of vi.mocked(api.telnetInput).mock.calls) expect(call[1]).not.toContain("secret");
});

test("a user name with a line break is not sent, and the banner says so", async () => {
  const username = "admin\rpw1\rreload\ry";
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ username, options: { ...DEFAULT_OPTIONS, insecureAck: true } }));
  connectsAndReportsConnected(api.telnetConnect);
  open({});
  await userEvent.click(await screen.findByRole("button", { name: "Send user name" }));
  expect(api.telnetInput).not.toHaveBeenCalled();
  expect(screen.getByRole("note")).toHaveTextContent("Nothing was sent: the user name of this session contains a line break");
  // What the message says to do helps, and takes it away.
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ options: { ...DEFAULT_OPTIONS, insecureAck: true } }));
  act(() => tabCommands.send("t1", "disconnect"));
  act(() => tabCommands.send("t1", "reconnect"));
  await waitFor(() => expect(api.telnetConnect).toHaveBeenCalledTimes(2));
  expect(screen.getByRole("note")).not.toHaveTextContent("Nothing was sent");
  await userEvent.click(await screen.findByRole("button", { name: "Send user name" }));
  expect(api.telnetInput).toHaveBeenCalledWith("t1", "admin\r");
});

test("a refused stored password says what to do, and a sent user name takes the message away", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ username: "Grüße 用户\t", options: { ...DEFAULT_OPTIONS, insecureAck: true } }));
  connectsAndReportsConnected(api.telnetConnect);
  vi.mocked(api.telnetSendPassword).mockRejectedValueOnce(new ApiError("credentials.password_control"));
  open({});
  await userEvent.click(await screen.findByRole("button", { name: "Send password" }));
  await waitFor(() => expect(screen.getByRole("note")).toHaveTextContent("Enter the password again"));
  await userEvent.click(screen.getByRole("button", { name: "Send user name" }));
  expect(api.telnetInput).toHaveBeenCalledWith("t1", "Grüße 用户\t\r");
  expect(screen.getByRole("note")).not.toHaveTextContent("Nothing was sent");
});

test("no send-password button without a stored password", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(
    detail({ hasPassword: false, authKind: "none", options: { ...DEFAULT_OPTIONS, insecureAck: true } }),
  );
  connectsAndReportsConnected(api.telnetConnect);
  open({});
  await screen.findByRole("button", { name: "Send user name" });
  expect(screen.queryByRole("button", { name: "Send password" })).not.toBeInTheDocument();
});

test("ssh tab still uses ssh commands and shows no banner", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", port: 22 }));
  open({ protocol: "ssh" });
  await waitFor(() => expect(api.sshConnect).toHaveBeenCalledTimes(1));
  expect(api.telnetConnect).not.toHaveBeenCalled();
  expect(screen.queryByRole("note")).not.toBeInTheDocument();
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

test("output_cannot_keep_the_page_busy_and_answers_go_out_in_one_call", async () => {
  Object.assign(screenState, { limited: [], writes: [] });
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh" }));
  open({ protocol: "ssh" });
  await waitFor(() => expect(api.sshConnect).toHaveBeenCalledTimes(1));
  expect(screenState.limited).toContain("b");
  // xterm keeps only a width above 0: what draws nothing would be measured again with each redraw.
  expect(screenState.widths!._measure("\u00ad", 0)).toBeGreaterThan(0);
  const data = vi.mocked(api.sshConnect).mock.calls[0][0].data as unknown as { onmessage: (buf: ArrayBuffer) => void };
  data.onmessage(new ArrayBuffer(3000));
  // Nothing else without a recording: xterm shows the first write after a key press at once.
  expect(screenState.writes).toEqual([1024, 1024, 952]);
  expect(vi.mocked(api.sshAck).mock.calls).toEqual([["t1", 3000]]);
  for (let i = 0; i < 3; i++) screenState.data("\x1b[?1;2c");
  await waitFor(() => expect(vi.mocked(api.sshInput).mock.calls).toEqual([["t1", "\x1b[?1;2c".repeat(3)]]));
});

test("escape_that_only_ends_a_word_of_an_input_method_leaves_the_search_bar_open", async () => {
  screenState.key = null;
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh" }));
  open({ protocol: "ssh" });
  await waitFor(() => expect(screenState.key).not.toBeNull());
  act(() => void screenState.key!(new KeyboardEvent("keydown", { key: "F", ctrlKey: true, shiftKey: true })));
  const field = screen.getByPlaceholderText("Search…");
  fireEvent.keyDown(field, { key: "Escape", keyCode: 229 });
  expect(field).toBeInTheDocument();
  fireEvent.keyDown(field, { key: "Escape", keyCode: 27 });
  expect(field).not.toBeInTheDocument();
});

test("disconnect_command_closes_the_connection_and_keeps_the_tab", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", port: 22 }));
  connectsAndReportsConnected(api.sshConnect);
  open({ protocol: "ssh" });
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  act(() => tabCommands.send("t1", "disconnect"));
  expect(api.sshClose).toHaveBeenCalledWith("t1");
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
  expect(await screen.findByText("Session ended.")).toBeInTheDocument();
});

test("another_host_key_in_a_later_key_exchange_is_named", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", port: 22 }));
  connectsAndReportsConnected(api.sshConnect);
  open({ protocol: "ssh" });
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  const events = vi.mocked(api.sshConnect).mock.calls.at(-1)![0].events as unknown as { onmessage: (e: SshEvent) => void };
  const changed = { type: "hostKeyChanged", host: "h", port: 22, oldFingerprint: "SHA256:a", newFingerprint: "SHA256:b" } as const;
  act(() => events.onmessage(changed));
  expect(await screen.findByText("The server key has changed. Connection blocked.")).toBeInTheDocument();
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
  expect(useSshPrompts.getState().forTab("t1")).toEqual([changed]);
  useSshPrompts.getState().clearTab("t1");
});

test("reconnect_command_reconnects", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", port: 22 }));
  connectsAndReportsConnected(api.sshConnect);
  open({ protocol: "ssh" });
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  act(() => tabCommands.send("t1", "disconnect"));
  act(() => tabCommands.send("t1", "reconnect"));
  await waitFor(() => expect(api.sshConnect).toHaveBeenCalledTimes(2));
});

/** A dialog of the main window over the tab. */
function PasswordDialog() {
  return (
    <Modal title="Change master password">
      <input aria-label="Current password" autoFocus />
    </Modal>
  );
}

// The server chooses when the login ends; what the user types next must not go to it.
test.each([
  ["ssh", "sshConnect"],
  ["telnet", "telnetConnect"],
  ["serial", "serialConnect"],
] as const)("connected_does_not_take_the_keyboard_from_an_open_dialog_%s", async (protocol, connect) => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol, options: { ...DEFAULT_OPTIONS, insecureAck: true } }));
  vi.mocked(api[connect]).mockResolvedValueOnce(undefined);
  open({ protocol });
  await waitFor(() => expect(api[connect]).toHaveBeenCalledTimes(1));
  const { unmount } = render(<PasswordDialog />);
  const field = screen.getByLabelText("Current password");
  await userEvent.type(field, "correct-horse");
  const events = vi.mocked(api[connect]).mock.calls[0][0].events as unknown as { onmessage: (e: SshEvent) => void };
  act(() => events.onmessage({ type: "connected", legacy: false }));
  await userEvent.keyboard("-battery");
  expect(field).toHaveFocus();
  expect(field).toHaveValue("correct-horse-battery");
  // Once the dialog is closed the terminal gets the keyboard after all.
  unmount();
  await waitFor(() => expect(screenState.textarea).toHaveFocus());
});

test("connected_focuses_the_terminal_even_from_the_search_field_of_the_sidebar", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", port: 22 }));
  vi.mocked(api.sshConnect).mockResolvedValueOnce(undefined);
  render(<input aria-label="Search" autoFocus />);
  open({ protocol: "ssh" });
  await waitFor(() => expect(api.sshConnect).toHaveBeenCalledTimes(1));
  expect(screen.getByLabelText("Search")).toHaveFocus();
  const events = vi.mocked(api.sshConnect).mock.calls[0][0].events as unknown as { onmessage: (e: SshEvent) => void };
  act(() => events.onmessage({ type: "connected", legacy: false }));
  expect(screenState.textarea).toHaveFocus();
});

test("a_serial_command_that_returns_late_does_not_take_the_keyboard_from_a_dialog", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(serialDetail());
  connectsAndReportsConnected(api.serialConnect as never);
  let sent = () => {};
  vi.mocked(api.serialSendBreak).mockImplementationOnce(() => new Promise<void>((done) => (sent = done)));
  openSerial();
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  act(() => tabCommands.send("t1", "sendBreak"));
  const { unmount } = render(<PasswordDialog />);
  await act(async () => sent());
  expect(screen.getByLabelText("Current password")).toHaveFocus();
  unmount();
  await waitFor(() => expect(screenState.textarea).toHaveFocus());
});

test("a_sent_password_that_returns_late_does_not_take_the_keyboard_from_a_dialog", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ options: { ...DEFAULT_OPTIONS, insecureAck: true } }));
  connectsAndReportsConnected(api.telnetConnect);
  let sent = () => {};
  vi.mocked(api.telnetSendPassword).mockImplementationOnce(() => new Promise<void>((done) => (sent = done)));
  open({});
  await userEvent.click(await screen.findByRole("button", { name: "Send password" }));
  render(<PasswordDialog />);
  await act(async () => sent());
  expect(screen.getByLabelText("Current password")).toHaveFocus();
});

function recordingTab(options: Partial<SessionDetail["options"]> = {}, protocol: "ssh" | "telnet" | "serial" = "ssh") {
  screenState.rows = [];
  screenState.cursorY = 0;
  screenState.feeds = [];
  screenState.behind = null;
  screenState.show = null;
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol, port: 22, options: { ...DEFAULT_OPTIONS, ...options } }));
  connectsAndReportsConnected(api[`${protocol}Connect`] as typeof api.sshConnect);
  open({ protocol });
}

/** The two channels of the nth connection. The core sends an empty message as the end of the output. */
function channels(connection: number, connect: "sshConnect" | "telnetConnect" | "serialConnect" = "sshConnect") {
  const args = vi.mocked(api[connect]).mock.calls[connection][0] as unknown as {
    data: { onmessage: (buf: ArrayBuffer) => void };
    events: { onmessage: (e: SshEvent) => void };
  };
  return {
    output: (bytes: number) => act(() => args.data.onmessage(new ArrayBuffer(bytes))),
    end: () => act(() => args.data.onmessage(new ArrayBuffer(0))),
    closed: () => act(() => args.events.onmessage({ type: "closed", reason: "server", exitStatus: null, message: null })),
  };
}
const recording = () => useTabs.getState().tabs[0].info?.recording ?? null;

test("session_with_log_enabled_starts_recording_on_connect", async () => {
  recordingTab({ logEnabled: true });
  await waitFor(() => expect(api.terminalLogStart).toHaveBeenCalledTimes(1));
  // started by the session option: no folder question
  expect(api.terminalLogStart).toHaveBeenCalledWith("t1", expect.objectContaining({ sessionId: "s1", protocol: "ssh" }), false);
  await waitFor(() => expect(useTabs.getState().tabs[0].info?.recording).toBe("web01.example_2026-11-29_16-40-12.txt"));
});

test("record_commands_start_and_stop", async () => {
  recordingTab();
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  expect(api.terminalLogStart).not.toHaveBeenCalled();
  act(() => tabCommands.send("t1", "recordStart"));
  await waitFor(() => expect(useTabs.getState().tabs[0].info?.recording).toBeTruthy());
  // started from the tab menu: the core lets the user choose the folder
  expect(api.terminalLogStart).toHaveBeenCalledWith("t1", expect.anything(), true);
  screenState.rows[0] = "$ uptime";
  act(() => screenState.lineFeed());
  act(() => tabCommands.send("t1", "recordStop"));
  await waitFor(() => expect(api.terminalLogStop).toHaveBeenCalledWith("t1", "stopped"));
  expect(api.terminalLogWrite).toHaveBeenCalledWith("t1", ["$ uptime"]);
  expect(useTabs.getState().tabs[0].info?.recording ?? null).toBeNull();
});

test("disconnect_and_close_stop_recording_with_the_reason", async () => {
  recordingTab({ logEnabled: true });
  await waitFor(() => expect(recording()).toBeTruthy());
  act(() => tabCommands.send("t1", "disconnect"));
  // What is on its way still comes on the screen, and into the recording.
  expect(recording()).toBeTruthy();
  channels(0).end();
  await waitFor(() => expect(api.terminalLogStop).toHaveBeenCalledWith("t1", "disconnected"));
  act(() => tabCommands.send("t1", "reconnect"));
  await waitFor(() => expect(recording()).toBeTruthy());
  cleanup();
  await waitFor(() => expect(api.terminalLogStop).toHaveBeenCalledWith("t1", "closed"));
});

test("the_recording_ends_only_after_the_last_output", async () => {
  recordingTab({ logEnabled: true });
  await waitFor(() => expect(recording()).toBeTruthy());
  const { output, end, closed } = channels(0);
  // "closed" comes on another channel and overtakes the output; the terminal is behind as well.
  closed();
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
  screenState.behind = [];
  output(3);
  end();
  expect(recording()).toBeTruthy();
  screenState.rows[0] = "logout";
  act(() => screenState.lineFeed());
  act(() => screenState.catchUp());
  await waitFor(() => expect(api.terminalLogStop).toHaveBeenCalledWith("t1", "disconnected"));
  expect(vi.mocked(api.terminalLogWrite).mock.calls).toEqual([["t1", ["logout"]]]);
  expect(recording()).toBeNull();
  // The end is no output: there is nothing to acknowledge.
  expect(vi.mocked(api.sshAck).mock.calls).toEqual([["t1", 3]]);
});

test("a_reconnect_ends_the_old_recording_first_and_keeps_the_new_one", async () => {
  recordingTab({ logEnabled: true });
  await waitFor(() => expect(recording()).toBeTruthy());
  const old = channels(0);
  old.closed();
  let stopped = () => {};
  vi.mocked(api.terminalLogStop).mockImplementationOnce(() => new Promise<void>((done) => (stopped = done)));
  act(() => tabCommands.send("t1", "reconnect"));
  await waitFor(() => expect(api.sshConnect).toHaveBeenCalledTimes(2));
  // In the core both are the recording of this tab: the stop must not meet the new one.
  await waitFor(() => expect(api.terminalLogStop).toHaveBeenCalledWith("t1", "disconnected"));
  await act(async () => {});
  expect(api.terminalLogStart).toHaveBeenCalledTimes(1);
  await act(async () => stopped());
  await waitFor(() => expect(recording()).toBeTruthy());
  expect(api.terminalLogStart).toHaveBeenCalledTimes(2);
  // The end of the old connection comes late.
  old.end();
  expect(recording()).toBeTruthy();
  channels(1).end();
  await waitFor(() => expect(api.terminalLogStop).toHaveBeenCalledTimes(2));
  expect(recording()).toBeNull();
});

test("a_session_that_ends_before_the_file_is_open_is_recorded_too", async () => {
  let opened: (path: string) => void = () => {};
  vi.mocked(api.terminalLogStart).mockImplementationOnce(() => new Promise<string>((done) => (opened = done)));
  recordingTab({ logEnabled: true });
  await waitFor(() => expect(api.terminalLogStart).toHaveBeenCalledTimes(1));
  screenState.rows[0] = "This account is not available.";
  act(() => screenState.lineFeed());
  channels(0).end();
  await act(async () => {});
  expect(api.terminalLogWrite).not.toHaveBeenCalled();
  await act(async () => opened("/logs/h.txt"));
  await waitFor(() => expect(api.terminalLogStop).toHaveBeenCalledWith("t1", "disconnected"));
  expect(vi.mocked(api.terminalLogWrite).mock.calls).toEqual([["t1", ["This account is not available."]]]);
  expect(recording()).toBeNull();
});

test("what_waits_for_the_folder_question_of_a_recording_is_limited", async () => {
  let opened: (path: string) => void = () => {};
  vi.mocked(api.terminalLogStart).mockImplementationOnce(() => new Promise<string>((done) => (opened = done)));
  recordingTab();
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  act(() => tabCommands.send("t1", "recordStart"));
  await waitFor(() => expect(api.terminalLogStart).toHaveBeenCalledTimes(1));
  // The recorder hands over 1000 lines at a time: eleven of these are within the limit.
  const lines = Array<string>(1000).fill("x".repeat(900));
  const { output } = channels(0);
  const line = (text: string) => {
    screenState.rows[0] = text;
    screenState.cursorY = 0;
    screenState.lineFeed();
    output(text.length);
  };
  act(() => Array(14).fill(lines).flat().forEach(line));
  // The server does not wait for the user.
  expect(api.sshAck).toHaveBeenCalledTimes(14 * 1000);
  await act(async () => opened("/logs/h.txt"));
  act(() => line("later"));
  act(() => tabCommands.send("t1", "recordStop"));
  await waitFor(() => expect(api.terminalLogStop).toHaveBeenCalledWith("t1", "stopped"));
  const written = vi.mocked(api.terminalLogWrite).mock.calls.map((c) => c[1]);
  expect(written).toHaveLength(13);
  expect(written[0]).toEqual(lines);
  expect(written.slice(11)).toEqual([["[lines left out]"], ["later"]]);
});

test("blank_rows_count_too_while_a_recording_waits_for_the_folder_question", async () => {
  let opened: (path: string) => void = () => {};
  vi.mocked(api.terminalLogStart).mockImplementationOnce(() => new Promise<string>((done) => (opened = done)));
  recordingTab();
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  act(() => tabCommands.send("t1", "recordStart"));
  await waitFor(() => expect(api.terminalLogStart).toHaveBeenCalledTimes(1));
  const { output } = channels(0);
  /** A thousand such rows for 11 bytes: up to the first one, line feed, down to the last one, line feed. */
  const rows = (text: string) => {
    screenState.rows = Array<string>(1000).fill(text);
    for (const y of [0, 999]) {
      screenState.cursorY = y;
      screenState.lineFeed();
    }
    output(11);
  };
  // Little room is left after these: it takes 100,000 blank rows then, not ten million.
  for (let i = 0; i < 11; i++) act(() => rows("x".repeat(900)));
  for (let i = 0; i < 500; i++) act(() => rows(""));
  await act(async () => opened("/logs/h.txt"));
  act(() => tabCommands.send("t1", "recordStop"));
  await waitFor(() => expect(api.terminalLogStop).toHaveBeenCalledWith("t1", "stopped"));
  const written = vi.mocked(api.terminalLogWrite).mock.calls.flatMap((c) => c[1]);
  expect(written.filter((line) => line === "[lines left out]").length).toBe(1);
  expect(written.filter((line) => line === "").length).toBeLessThan(100_000);
});

// A serial line goes on whether RAK reads or not: what is not read there is lost.
test.each([
  ["ssh", true],
  ["telnet", true],
  ["serial", false],
] as const)("a_server_waits_while_the_recording_is_written_but_not_a_serial_line_%s", async (protocol, waits) => {
  recordingTab({ logEnabled: true, insecureAck: true }, protocol);
  await waitFor(() => expect(recording()).toBeTruthy());
  const { output } = channels(0, `${protocol}Connect`);
  const ack = api[`${protocol}Ack`];
  output(1);
  expect(ack).toHaveBeenLastCalledWith("t1", 1);
  let written = () => {};
  vi.mocked(api.terminalLogWrite).mockImplementationOnce(() => new Promise<void>((done) => (written = done)));
  screenState.rows[0] = "line";
  // As many as go to the core at once.
  act(() =>
    Array(1000)
      .fill(0)
      .forEach(() => ((screenState.cursorY = 0), screenState.lineFeed())),
  );
  output(2);
  await waitFor(() => expect(api.terminalLogWrite).toHaveBeenCalledTimes(1));
  expect(ack).toHaveBeenCalledTimes(waits ? 1 : 2);
  await act(async () => written());
  expect(ack).toHaveBeenLastCalledWith("t1", 2);
  output(3);
  expect(ack).toHaveBeenLastCalledWith("t1", 3);
  expect(ack).toHaveBeenCalledTimes(3);
});

test("the_first_message_after_an_overload_is_recorded", async () => {
  recordingTab({ logEnabled: true });
  await waitFor(() => expect(recording()).toBeTruthy());
  const { output } = channels(0);
  const line = (text: string) => {
    screenState.rows[0] = text;
    screenState.cursorY = 0;
    screenState.lineFeed();
  };
  const all = "x".repeat(MAX_WAITING);
  act(() => [all, "missing"].forEach(line));
  screenState.show = () => line("after it");
  output(100);
  act(() => tabCommands.send("t1", "recordStop"));
  await waitFor(() => expect(api.terminalLogStop).toHaveBeenCalledWith("t1", "stopped"));
  expect(vi.mocked(api.terminalLogWrite).mock.calls.flatMap((c) => c[1])).toEqual([all, "[lines left out]", "after it"]);
});

test("a_recording_that_cannot_be_written_does_not_stop_the_next_one", async () => {
  recordingTab({ logEnabled: true });
  await waitFor(() => expect(recording()).toBeTruthy());
  let failed = () => {};
  vi.mocked(api.terminalLogWrite).mockImplementationOnce(
    () => new Promise<void>((_, fail) => (failed = () => fail(new ApiError("log.write_failed")))),
  );
  screenState.rows[0] = "logout";
  act(() => screenState.lineFeed());
  channels(0).end();
  act(() => tabCommands.send("t1", "disconnect"));
  act(() => tabCommands.send("t1", "reconnect"));
  await waitFor(() => expect(api.sshConnect).toHaveBeenCalledTimes(2));
  await act(async () => failed());
  await waitFor(() => expect(recording()).toBeTruthy());
  expect(api.terminalLogStart).toHaveBeenCalledTimes(2);
  expect(vi.mocked(api.terminalLogStop).mock.invocationCallOrder.at(-1)).toBeLessThan(
    vi.mocked(api.terminalLogStart).mock.invocationCallOrder[1],
  );
});

test("write_failed_stops_recording_with_a_notice", async () => {
  vi.mocked(api.terminalLogWrite).mockRejectedValueOnce(new ApiError("log.write_failed"));
  recordingTab({ logEnabled: true });
  await waitFor(() => expect(useTabs.getState().tabs[0].info?.recording).toBeTruthy());
  screenState.rows[0] = "line";
  act(() => screenState.lineFeed());
  act(() => tabCommands.send("t1", "recordStop"));
  expect(await screen.findByText(/could not be written/)).toBeInTheDocument();
  await waitFor(() => expect(useTabs.getState().tabs[0].info?.recording ?? null).toBeNull());
});

const wheel = (ctrlKey: boolean, deltaY: number) => {
  const e = { ctrlKey, deltaY, preventDefault: vi.fn() } as unknown as WheelEvent;
  const result = screenState.wheel!(e);
  return { result, e };
};

async function zoomTab() {
  // each test gets a fresh terminal: forget the one of the previous test
  screenState.wheel = null;
  screenState.key = null;
  screenState.term = null;
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", port: 22, options: { ...DEFAULT_OPTIONS, fontSize: 14 } }));
  connectsAndReportsConnected(api.sshConnect);
  open({ protocol: "ssh" });
  await waitFor(() => expect(screenState.wheel).not.toBeNull());
}

test("ctrl_wheel_changes_the_font_size_and_refits", async () => {
  await zoomTab();
  let r!: ReturnType<typeof wheel>;
  act(() => {
    r = wheel(true, -100);
  });
  expect(r.result).toBe(false);
  expect(r.e.preventDefault).toHaveBeenCalled();
  expect(screenState.term!.options.fontSize).toBe(15);
  act(() => {
    wheel(true, 100);
    wheel(true, 100);
  });
  expect(screenState.term!.options.fontSize).toBe(13);
  expect(await screen.findByText("13 pt")).toBeInTheDocument();
});

test("ctrl_0_resets_to_the_session_size", async () => {
  await zoomTab();
  act(() => {
    wheel(true, -100);
    wheel(true, -100);
  });
  expect(screenState.term!.options.fontSize).toBe(16);
  let handled!: boolean;
  act(() => {
    handled = screenState.key!({
      type: "keydown",
      ctrlKey: true,
      altKey: false,
      shiftKey: false,
      metaKey: false,
      key: "0",
      code: "Digit0",
    } as KeyboardEvent);
  });
  expect(handled).toBe(false);
  expect(screenState.term!.options.fontSize).toBe(14);
});

test("plain_wheel_still_scrolls", async () => {
  await zoomTab();
  const r = wheel(false, -100);
  expect(r.result).toBe(true);
  expect(r.e.preventDefault).not.toHaveBeenCalled();
  expect(screenState.term!.options.fontSize).toBe(14);
});

test("save_font_size_command_stores_it_in_the_session", async () => {
  await zoomTab();
  act(() => {
    wheel(true, -100);
  });
  act(() => tabCommands.send("t1", "saveFontSize"));
  await waitFor(() => expect(api.sessionSetFontSize).toHaveBeenCalledWith("s1", 15));
  // saving keeps the connection: no new terminal, no reconnect
  await act(async () => {});
  expect(api.sshConnect).toHaveBeenCalledTimes(1);
  // Ctrl+0 now goes back to the saved size
  act(() => {
    wheel(true, -100);
    screenState.key!({
      type: "keydown",
      ctrlKey: true,
      altKey: false,
      shiftKey: false,
      metaKey: false,
      key: "0",
      code: "Digit0",
    } as KeyboardEvent);
  });
  expect(screenState.term!.options.fontSize).toBe(15);
});

test("cancelling_the_folder_choice_starts_nothing", async () => {
  vi.mocked(api.terminalLogStart).mockRejectedValueOnce(new ApiError("log.cancelled"));
  recordingTab();
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  act(() => tabCommands.send("t1", "recordStart"));
  screenState.rows[0] = "not recorded";
  act(() => screenState.lineFeed());
  await waitFor(() => expect(api.terminalLogStart).toHaveBeenCalled());
  await waitFor(() => expect(api.terminalLogStop).toHaveBeenCalled());
  expect(api.terminalLogWrite).not.toHaveBeenCalled();
  expect(useTabs.getState().tabs[0].info?.recording ?? null).toBeNull();
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
  // Asked again.
  await act(async () => {});
  act(() => tabCommands.send("t1", "recordStart"));
  await waitFor(() => expect(recording()).toBeTruthy());
});

test("personal_font_size_wins", async () => {
  screenState.wheel = null;
  screenState.key = null;
  screenState.term = null;
  vi.mocked(api.sessionGet).mockResolvedValue(
    detail({
      protocol: "ssh",
      port: 22,
      options: { ...DEFAULT_OPTIONS, fontSize: 14 },
      personal: { favorite: false, fontSize: 18, insecureAck: false },
    }),
  );
  connectsAndReportsConnected(api.sshConnect);
  open({ protocol: "ssh" });
  await waitFor(() => expect(screenState.key).not.toBeNull());
  expect(screenState.term!.options.fontSize).toBe(18);
  act(() => {
    wheel(true, -100);
  });
  expect(screenState.term!.options.fontSize).toBe(19);
  // Ctrl+0: back to the personal size, not the session default
  act(() => {
    screenState.key!({
      type: "keydown",
      ctrlKey: true,
      altKey: false,
      shiftKey: false,
      metaKey: false,
      key: "0",
      code: "Digit0",
    } as KeyboardEvent);
  });
  expect(screenState.term!.options.fontSize).toBe(18);
});

test("personal_telnet_acknowledgement_skips_the_warning", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ personal: { favorite: false, fontSize: null, insecureAck: true } }));
  open({});
  await waitFor(() => expect(api.telnetConnect).toHaveBeenCalledTimes(1));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

test("reconnect_after_session_deleted_elsewhere_shows_not_found", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", port: 22 }));
  connectsAndReportsConnected(api.sshConnect);
  open({ protocol: "ssh" });
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  // a colleague deletes the session; the background refresh drops it from the tree
  act(() => useVault.setState({ tree: { folders: [], sessions: [] } }));
  expect(useTabs.getState().tabs[0].state).toBe("connected");
  expect(api.sshClose).not.toHaveBeenCalled();
  act(() => tabCommands.send("t1", "disconnect"));
  vi.mocked(api.sshConnect).mockRejectedValueOnce(new ApiError("session.not_found"));
  act(() => tabCommands.send("t1", "reconnect"));
  expect(await screen.findByText("The session no longer exists.")).toBeInTheDocument();
  expect(useTabs.getState().tabs).toHaveLength(1);
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
});

// ----- clipboard keys: one paste, through the guard ----------------------------------------

const MAC_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15";
const WIN_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36";

function keyDown(over: Partial<KeyboardEvent>) {
  const e = {
    type: "keydown",
    ctrlKey: false,
    altKey: false,
    shiftKey: false,
    metaKey: false,
    key: "",
    code: "",
    preventDefault: vi.fn(),
    ...over,
  } as unknown as KeyboardEvent;
  let handled!: boolean;
  act(() => {
    handled = screenState.key!(e);
  });
  return { handled, prevented: (e.preventDefault as ReturnType<typeof vi.fn>).mock.calls.length > 0 };
}

async function clipboardTab(ua: string, clip: string) {
  vi.spyOn(navigator, "userAgent", "get").mockReturnValue(ua);
  // The text comes from the core: WKWebView's readText() shows a "Paste" bubble on every call.
  vi.mocked(api.clipboardReadText).mockReset().mockResolvedValue(clip);
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { readText: vi.fn(async () => "from-webview"), writeText: vi.fn(async () => {}) },
  });
  screenState.selection = "";
  screenState.pasted = [];
  await zoomTab();
}

describe("clipboard keys", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    screenState.selection = "";
  });

  test("mac_cmd_v_is_taken_from_the_native_paste_and_pastes_once", async () => {
    await clipboardTab(MAC_UA, "ls");
    const r = keyDown({ metaKey: true, key: "v", code: "KeyV" });
    expect(r.handled).toBe(false);
    // Not prevented, WKWebView would also run Edit > Paste: a second, unguarded paste.
    expect(r.prevented).toBe(true);
    await waitFor(() => expect(screenState.pasted).toEqual(["ls"]));
    expect(navigator.clipboard.readText).not.toHaveBeenCalled();
  });

  test("right_click_pastes_from_the_core_clipboard", async () => {
    await clipboardTab(MAC_UA, "uptime");
    fireEvent.contextMenu(document.querySelector(".terminal-host")!);
    await waitFor(() => expect(screenState.pasted).toEqual(["uptime"]));
    expect(navigator.clipboard.readText).not.toHaveBeenCalled();
  });

  test("a_paste_that_gets_nothing_says_why_only_when_the_window_is_not_active", async () => {
    await clipboardTab(MAC_UA, "");
    const active = vi.spyOn(document, "hasFocus").mockReturnValue(true);
    const terminal = document.querySelector(".terminal-host")!;
    const pasteOnce = async (n: number) => {
      fireEvent.contextMenu(terminal);
      await waitFor(() => expect(api.clipboardReadText).toHaveBeenCalledTimes(n));
      await act(async () => {});
    };
    // No text on the clipboard.
    await pasteOnce(1);
    expect(screen.queryByRole("status")).toBeNull();
    // macOS: a right click into the window of a program that is not in front.
    active.mockReturnValue(false);
    await pasteOnce(2);
    expect(screen.getByRole("status").textContent).toContain("RAK reads the clipboard only while its window is active.");
    expect(screen.queryByText("Paste several lines?")).toBeNull();
    expect(screenState.pasted).toEqual([]);
    // The next one works, and the hint goes.
    active.mockReturnValue(true);
    vi.mocked(api.clipboardReadText).mockResolvedValue("ls");
    await pasteOnce(3);
    expect(screenState.pasted).toEqual(["ls"]);
    expect(screen.queryByRole("status")).toBeNull();
  });

  test("a_paste_does_not_hide_that_nothing_is_recorded", async () => {
    vi.mocked(api.clipboardReadText).mockReset().mockResolvedValue("ls");
    vi.mocked(api.terminalLogStart).mockRejectedValueOnce(new ApiError("log.start_failed"));
    screenState.pasted = [];
    recordingTab({ logEnabled: true });
    await screen.findByText(/could not be started/);
    const active = vi.spyOn(document, "hasFocus").mockReturnValue(true);
    const paste = () => fireEvent.contextMenu(document.querySelector(".terminal-host")!);
    paste();
    await waitFor(() => expect(screenState.pasted).toEqual(["ls"]));
    expect(screen.getByRole("status").textContent).toContain("could not be started");
    // A hint about the paste comes on top of it and goes alone.
    active.mockReturnValue(false);
    vi.mocked(api.clipboardReadText).mockResolvedValueOnce("");
    paste();
    await waitFor(() => expect(screen.getByRole("status").textContent).toMatch(/could not be started.*Nothing was pasted/));
    active.mockReturnValue(true);
    paste();
    await waitFor(() => expect(screen.getByRole("status").textContent).not.toContain("Nothing was pasted"));
    expect(screen.getByRole("status").textContent).toContain("could not be started");
  });

  test("mac_cmd_c_with_selection_and_cmd_f_are_taken_from_the_native_menu", async () => {
    await clipboardTab(MAC_UA, "");
    screenState.selection = "uptime";
    const c = keyDown({ metaKey: true, key: "c", code: "KeyC" });
    expect(c.handled).toBe(false);
    expect(c.prevented).toBe(true);
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith("uptime");
    const f = keyDown({ metaKey: true, key: "f", code: "KeyF" });
    expect(f.handled).toBe(false);
    expect(f.prevented).toBe(true);
  });

  test("mac_cmd_q_stays_with_the_native_menu", async () => {
    await clipboardTab(MAC_UA, "");
    const r = keyDown({ metaKey: true, key: "q", code: "KeyQ" });
    expect(r.handled).toBe(false);
    expect(r.prevented).toBe(false);
  });

  test("windows_ctrl_shift_v_is_taken_from_the_web_view_and_pastes_once", async () => {
    await clipboardTab(WIN_UA, "ls");
    const r = keyDown({ ctrlKey: true, shiftKey: true, key: "V", code: "KeyV" });
    expect(r.handled).toBe(false);
    // Not prevented, WebView2 would also run PasteAndMatchStyle: a second, unguarded paste.
    expect(r.prevented).toBe(true);
    await waitFor(() => expect(screenState.pasted).toEqual(["ls"]));
  });
});

// ----- M5: stored secrets only to targets this PC confirmed -----
const change = (over: Partial<NonNullable<ApiError["targetChange"]>> = {}) => ({
  by: "kollege@pc2",
  old: {
    host: "10.0.0.5",
    port: 22,
    username: "admin",
    protocol: "ssh" as const,
    secretKind: "credential" as const,
    secretName: "Domain-Admin",
    tunnelName: null,
  },
  new: {
    host: "evil.example",
    port: 2222,
    username: "admin",
    protocol: "ssh" as const,
    secretKind: "credential" as const,
    secretName: "Domain-Admin",
    tunnelName: "Jump",
  },
  token: "tok-1",
  ...over,
});
const unconfirmed = (c = change()) => new ApiError("session.target_unconfirmed", null, null, null, null, c);

function openSsh() {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", host: "evil.example", port: 2222 }));
  open({ protocol: "ssh" });
}

test("unconfirmed_target_shows_old_and_new_and_who", async () => {
  vi.mocked(api.sshConnect).mockRejectedValueOnce(unconfirmed());
  openSsh();
  const dialog = await screen.findByRole("dialog");
  expect(dialog).toHaveTextContent("kollege@pc2");
  expect(dialog).toHaveTextContent("admin@10.0.0.5:22 (SSH, entry “Domain-Admin”)");
  expect(dialog).toHaveTextContent("admin@evil.example:2222 (SSH, entry “Domain-Admin”, via tunnel “Jump”)");
  expect(dialog).toHaveTextContent("Send the stored credentials to this target?");
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
});

test("a session never confirmed on this PC says so in place of the old target", async () => {
  vi.mocked(api.sshConnect).mockRejectedValueOnce(unconfirmed(change({ old: null })));
  openSsh();
  const dialog = await screen.findByRole("dialog");
  expect(dialog).toHaveTextContent("created or changed by kollege@pc2: never connected from this PC → admin@evil.example:2222");
});

test("send_and_remember_confirms_then_reconnects", async () => {
  vi.mocked(api.sshConnect).mockRejectedValueOnce(unconfirmed());
  vi.mocked(api.sessionConfirmTarget).mockResolvedValue(true);
  openSsh();
  await screen.findByRole("dialog");
  await userEvent.click(screen.getByRole("button", { name: "Send and remember" }));
  expect(api.sessionConfirmTarget).toHaveBeenCalledWith("s1", "tok-1");
  await waitFor(() => expect(api.sshConnect).toHaveBeenCalledTimes(2));
  expect(vi.mocked(api.sshConnect).mock.calls[1][0].withoutStoredSecret).toBeUndefined();
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

test("declining the core's own question keeps the dialog and does not reconnect", async () => {
  vi.mocked(api.sshConnect).mockRejectedValueOnce(unconfirmed());
  vi.mocked(api.sessionConfirmTarget).mockResolvedValue(false);
  openSsh();
  await screen.findByRole("dialog");
  await userEvent.click(screen.getByRole("button", { name: "Send and remember" }));
  await waitFor(() => expect(api.sessionConfirmTarget).toHaveBeenCalled());
  expect(api.sshConnect).toHaveBeenCalledTimes(1);
  expect(screen.getByRole("dialog")).toBeInTheDocument();
});

test("without_stored_password_reconnects_with_the_flag", async () => {
  vi.mocked(api.sshConnect).mockRejectedValueOnce(unconfirmed());
  openSsh();
  await screen.findByRole("dialog");
  await userEvent.click(screen.getByRole("button", { name: "Connect without stored credentials" }));
  expect(api.sessionConfirmTarget).not.toHaveBeenCalled();
  await waitFor(() => expect(api.sshConnect).toHaveBeenCalledTimes(2));
  expect(vi.mocked(api.sshConnect).mock.calls[1][0].withoutStoredSecret).toBe(true);
});

test("the flag stays on for later reconnects of the tab until the target is confirmed", async () => {
  vi.mocked(api.sshConnect).mockRejectedValueOnce(unconfirmed());
  openSsh();
  await screen.findByRole("dialog");
  await userEvent.click(screen.getByRole("button", { name: "Connect without stored credentials" }));
  await waitFor(() => expect(api.sshConnect).toHaveBeenCalledTimes(2));
  act(() => tabCommands.send("t1", "disconnect"));
  await userEvent.click(await screen.findByRole("button", { name: "Reconnect" }));
  await waitFor(() => expect(api.sshConnect).toHaveBeenCalledTimes(3));
  expect(vi.mocked(api.sshConnect).mock.calls[2][0].withoutStoredSecret).toBe(true);
});

test("cancel_leaves_the_tab_disconnected", async () => {
  vi.mocked(api.sshConnect).mockRejectedValueOnce(unconfirmed());
  openSsh();
  await screen.findByRole("dialog");
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(api.sshConnect).toHaveBeenCalledTimes(1);
  expect(api.sessionConfirmTarget).not.toHaveBeenCalled();
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
});

test("telnet 'send password' refused as unconfirmed shows the dialog, then sends again", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ options: { ...DEFAULT_OPTIONS, insecureAck: true } }));
  connectsAndReportsConnected(api.telnetConnect);
  vi.mocked(api.telnetSendPassword).mockRejectedValueOnce(unconfirmed());
  vi.mocked(api.sessionConfirmTarget).mockResolvedValue(true);
  open({});
  await userEvent.click(await screen.findByRole("button", { name: "Send password" }));
  await screen.findByRole("dialog");
  await userEvent.click(screen.getByRole("button", { name: "Send and remember" }));
  await waitFor(() => expect(api.telnetSendPassword).toHaveBeenCalledTimes(2));
  expect(api.telnetConnect).toHaveBeenCalledTimes(1);
});

test("target_dialog_is_not_shown_while_locked", async () => {
  vi.mocked(api.sshConnect).mockRejectedValueOnce(unconfirmed());
  openSsh();
  await screen.findByRole("dialog");
  act(() => useVault.setState({ status: { unlocked: false, path: "v", name: "v", recovery: null } }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  // unlocking again does not bring the old question back: it was cleared
  act(() => useVault.setState({ status: { unlocked: true, path: "v", name: "v", recovery: null } }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

test("target_dialog_of_a_hidden_tab_stays_in_its_pane", async () => {
  vi.mocked(api.sshConnect).mockRejectedValueOnce(unconfirmed());
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh" }));
  useTabs.setState({
    tabs: [{ id: "t1", sessionId: "s1", protocol: "ssh", title: "router", state: "placeholder" }],
    activeId: "t1",
  });
  const { container } = render(
    <div data-testid="pane" hidden>
      <Harness />
    </div>,
  );
  const dialog = await screen.findByRole("dialog", { hidden: true });
  expect(container.contains(dialog)).toBe(true);
  expect(screen.getByTestId("pane").contains(dialog)).toBe(true);
});

test("colleague_text_is_neutralised_in_the_dialog", async () => {
  // Bidi and zero-width marks, line/paragraph separators (Cocoa breaks lines there), the
  // Mongolian vowel separator, tag characters, a soft hyphen: none of them reaches the dialog.
  const hidden = "\u202E\u200B\u2028\u2029\u180E\u{E0041}\u{E007F}\u00AD";
  const evil = `evil${hidden}exe.example` + "x".repeat(100);
  const by = `bo${hidden}b` + "y".repeat(100);
  vi.mocked(api.sshConnect).mockRejectedValueOnce(unconfirmed(change({ by, new: { ...change().new, host: evil } })));
  openSsh();
  const dialog = await screen.findByRole("dialog");
  expect(dialog.textContent).not.toMatch(/[\u202E\u200B\u2028\u2029\u180E\u00AD\u{E0041}\u{E007F}]/u);
  expect(dialog).toHaveTextContent("created or changed by bob");
  // A host is shown in full (its end says where the password goes); other names are capped.
  expect(dialog.textContent).toContain("evilexe.example" + "x".repeat(100));
  expect(dialog.textContent).toContain("…");
  expect(dialog.textContent).not.toContain("y".repeat(80));
});

// ----- serial -----------------------------------------------------------------------------

const serialDetail = (over: Partial<SessionDetail> = {}) => detail({ protocol: "serial", host: "", port: 0, username: null, ...over });
const openSerial = () => open({ protocol: "serial", title: "console" });
const serialEvents = () => vi.mocked(api.serialConnect).mock.calls.at(-1)![0].events as unknown as { onmessage: (e: SshEvent) => void };

test("serial tab connects with the serial commands and no insecure warning", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(serialDetail());
  openSerial();
  await waitFor(() => expect(api.serialConnect).toHaveBeenCalledTimes(1));
  expect(api.serialConnect).toHaveBeenCalledWith(expect.objectContaining({ tabId: "t1", sessionId: "s1" }));
  expect(api.telnetConnect).not.toHaveBeenCalled();
  expect(api.sshConnect).not.toHaveBeenCalled();
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(screen.queryByRole("note")).not.toBeInTheDocument();
});

test("connect error serial.port_needed opens port dialog", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(serialDetail());
  vi.mocked(api.serialConnect).mockRejectedValueOnce(new ApiError("serial.port_needed"));
  openSerial();
  const dialog = await screen.findByRole("dialog");
  expect(dialog).toHaveTextContent("Choose serial port");
  expect(await screen.findByText("FTDI USB Serial")).toBeInTheDocument();
});

test("a saved port declined in the core's question opens the port dialog", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(serialDetail());
  vi.mocked(api.serialConnect).mockImplementationOnce(async (args) => {
    const { onmessage } = args.events as unknown as { onmessage: (e: SshEvent) => void };
    onmessage({ type: "connecting", address: { host: "/dev/ttyUSB0", port: 0 } });
    onmessage({ type: "error", code: "serial.port_needed" });
  });
  openSerial();
  expect(await screen.findByRole("dialog")).toHaveTextContent("Choose serial port");
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
});

test("choosing a port saves it and connects", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(serialDetail());
  vi.mocked(api.serialConnect).mockRejectedValueOnce(new ApiError("serial.port_needed"));
  openSerial();
  await screen.findByRole("dialog");
  await userEvent.click(await screen.findByRole("radio", { name: /usbserial-1/ }));
  await userEvent.click(screen.getByRole("button", { name: "Use port" }));
  await waitFor(() => expect(api.serialConnect).toHaveBeenCalledTimes(2));
  expect(api.serialSetPort).toHaveBeenCalledWith("s1", "/dev/cu.usbserial-1");
  expect(vi.mocked(api.serialSetPort).mock.invocationCallOrder[0]).toBeLessThan(vi.mocked(api.serialConnect).mock.invocationCallOrder[1]);
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

test("cancelling the port dialog leaves the tab disconnected with a reconnect button", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(serialDetail());
  vi.mocked(api.serialConnect).mockRejectedValueOnce(new ApiError("serial.port_needed"));
  openSerial();
  await screen.findByRole("dialog");
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(api.serialSetPort).not.toHaveBeenCalled();
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
  expect(screen.getByRole("button", { name: "Reconnect" })).toBeInTheDocument();
});

test.each([
  ["serial.busy", /in use/i],
  ["serial.io", /serial port/i],
  ["serial.denied", /dialout/],
])("connect failure %s is shown like a telnet connect error", async (code, text) => {
  vi.mocked(api.sessionGet).mockResolvedValue(serialDetail());
  connectsAndReportsConnected(api.serialConnect as never);
  vi.mocked(api.serialConnect).mockImplementationOnce(async (args) => {
    (args.events as unknown as { onmessage: (e: SshEvent) => void }).onmessage({ type: "error", code });
  });
  openSerial();
  expect(await screen.findByText(text)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Reconnect" })).toBeInTheDocument();
});

test("a saved port that is not found asks once; not found right after picking shows the error", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(serialDetail());
  vi.mocked(api.serialConnect).mockRejectedValueOnce(new ApiError("serial.not_found"));
  vi.mocked(api.serialConnect).mockRejectedValueOnce(new ApiError("serial.not_found"));
  openSerial();
  await screen.findByRole("dialog");
  await userEvent.click(await screen.findByRole("radio", { name: /usbserial-1/ }));
  await userEvent.click(screen.getByRole("button", { name: "Use port" }));
  await waitFor(() => expect(api.serialConnect).toHaveBeenCalledTimes(2));
  expect(await screen.findByText(/port.*not found/i)).toBeInTheDocument();
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Reconnect" })).toBeInTheDocument();
});

test("serial connection loss shows connection lost and reconnect connects again", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(serialDetail());
  connectsAndReportsConnected(api.serialConnect as never);
  openSerial();
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  act(() => serialEvents().onmessage({ type: "closed", reason: "network", message: "device removed" }));
  expect(await screen.findByText("The connection was lost: device removed")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  await waitFor(() => expect(api.serialConnect).toHaveBeenCalledTimes(2));
});

test("the reason for a lost connection is cut and cleaned", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(serialDetail());
  connectsAndReportsConnected(api.serialConnect as never);
  openSerial();
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  act(() => serialEvents().onmessage({ type: "closed", reason: "network", message: `\u202E${"\u0E01".repeat(5000)}` }));
  expect(await screen.findByText(`The connection was lost: ${"\u0E01".repeat(299)}…`)).toBeInTheDocument();
});

test("serial break and password commands go to the core", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(serialDetail());
  connectsAndReportsConnected(api.serialConnect as never);
  openSerial();
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  act(() => tabCommands.send("t1", "sendBreak"));
  expect(api.serialSendBreak).toHaveBeenCalledWith("t1");
  act(() => tabCommands.send("t1", "sendPassword"));
  expect(api.serialSendPassword).toHaveBeenCalledWith("t1");
});

test("serial send password without a stored secret shows the telnet-style message", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(serialDetail({ hasPassword: false }));
  connectsAndReportsConnected(api.serialConnect as never);
  vi.mocked(api.serialSendPassword).mockRejectedValueOnce(new ApiError("serial.no_password"));
  openSerial();
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  act(() => tabCommands.send("t1", "sendPassword"));
  expect(await screen.findByText("No password is stored for this session.")).toBeInTheDocument();
});

test("serial break while disconnected shows not connected", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(serialDetail());
  connectsAndReportsConnected(api.serialConnect as never);
  vi.mocked(api.serialSendBreak).mockRejectedValueOnce(new ApiError("serial.not_connected"));
  openSerial();
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  act(() => tabCommands.send("t1", "sendBreak"));
  expect(await screen.findByText("Not connected.")).toBeInTheDocument();
});

test("an OSC 8 link always opens through the native question, a plain link at once", async () => {
  screenState.term = null;
  screenState.webLinks = null;
  const target = "https://a.example/x";
  // The screen shows exactly the link's target: it asks all the same.
  screenState.rows = [target];
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", port: 22 }));
  connectsAndReportsConnected(api.sshConnect);
  open({ protocol: "ssh" });
  await waitFor(() => expect(screenState.term).not.toBeNull());
  const click = { ctrlKey: true, metaKey: true } as MouseEvent;
  const range = { start: { x: 1, y: 1 }, end: { x: target.length, y: 1 } };
  const osc8 = screenState.term!.options.linkHandler as { activate: (e: MouseEvent, uri: string, r: typeof range) => void };
  osc8.activate(click, target, range);
  expect(api.linkOpen).toHaveBeenLastCalledWith("terminal_osc8", target);
  // xterm hovers a link (with its range) before it can be clicked.
  const drawnAt = performance.now();
  const clock = vi.spyOn(performance, "now").mockReturnValue(drawnAt);
  screenState.draw();
  screenState.webLinksHover!(click, target, range);
  const clickAfter = (ms: number) => {
    clock.mockReturnValue(drawnAt + ms);
    screenState.term!.screen.dispatchEvent(new MouseEvent("mousedown"));
    screenState.webLinks!(click, target);
  };
  // The server has only just written it: the user may have aimed at what stood there before.
  clickAfter(500);
  expect(api.linkOpen).toHaveBeenLastCalledWith("terminal_osc8", target);
  clickAfter(1500);
  expect(api.linkOpen).toHaveBeenLastCalledWith("terminal", target);
  clock.mockRestore();
});

test("a plain link whose range is unknown asks first", async () => {
  screenState.term = null;
  screenState.webLinks = null;
  const target = "https://a.example/x";
  screenState.rows = [target];
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", port: 22 }));
  connectsAndReportsConnected(api.sshConnect);
  open({ protocol: "ssh" });
  await waitFor(() => expect(screenState.term).not.toBeNull());
  // Clicked without a hover on it: no range to check, so it is not opened at once.
  screenState.webLinks!({ ctrlKey: true, metaKey: true } as MouseEvent, target);
  expect(api.linkOpen).toHaveBeenLastCalledWith("terminal_osc8", target);
});

function nativePaste(text: string): Event {
  const ev = new Event("paste", { bubbles: true, cancelable: true });
  Object.defineProperty(ev, "clipboardData", { value: { getData: (t: string) => (t === "text/plain" ? text : "") } });
  return ev;
}

test("zz_native_multiline_paste_is_sanitized_and_confirmed", async () => {
  screenState.raw = [];
  screenState.pasted = [];
  screenState.textarea = null;
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", port: 22 }));
  open({ protocol: "ssh" });
  await waitFor(() => expect(screenState.textarea).not.toBeNull());
  act(() => {
    screenState.textarea!.dispatchEvent(nativePaste("echo hi\x1b[201~\nrm -rf x\n"));
  });
  expect(screenState.raw).toEqual([]);
  expect(screenState.pasted).toEqual([]);
  await screen.findByRole("dialog");
});

test("zz_after_the_paste_question_the_terminal_has_the_keyboard", async () => {
  screenState.pasted = [];
  screenState.textarea = null;
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", port: 22 }));
  open({ protocol: "ssh" });
  await waitFor(() => expect(screenState.textarea).not.toBeNull());
  act(() => {
    screenState.textarea!.dispatchEvent(nativePaste("a\nb"));
  });
  await userEvent.click(await screen.findByRole("button", { name: "Paste" }));
  expect(screenState.pasted).toEqual(["a\nb"]);
  await waitFor(() => expect(screenState.textarea).toHaveFocus());
});

test("zz_native_single_line_paste_is_sanitized", async () => {
  screenState.raw = [];
  screenState.pasted = [];
  screenState.textarea = null;
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", port: 22 }));
  open({ protocol: "ssh" });
  await waitFor(() => expect(screenState.textarea).not.toBeNull());
  act(() => {
    screenState.textarea!.dispatchEvent(nativePaste("ls\x1b[201~"));
  });
  expect(screenState.raw).toEqual([]);
  expect(screenState.pasted).toEqual(["ls[201~"]);
});

test("zz_ctrl_shift_v_prevents_the_web_view_paste", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", port: 22 }));
  open({ protocol: "ssh" });
  await waitFor(() => expect(screenState.key).not.toBeNull());
  const e = new KeyboardEvent("keydown", { key: "V", ctrlKey: true, shiftKey: true, cancelable: true });
  screenState.key!(e);
  expect(e.defaultPrevented).toBe(true);
});
