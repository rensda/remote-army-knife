import { tabCommands } from "../stores/tabCommands";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import RdpTab from "./RdpTab";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import CredentialDialog from "../dialogs/CredentialDialog";
import { useSshPrompts, type CredentialsEvent } from "../stores/sshPrompts";
import { useTabs, type Tab } from "../stores/tabs";
import { useVault } from "../stores/vault";
import type { RdpEvent } from "../types";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  Channel: class {
    onmessage: (m: unknown) => void = () => {};
  },
}));

const setFullscreen = vi.fn(async () => {});
vi.mock("@tauri-apps/api/window", () => ({
  getCurrentWindow: () => ({ setFullscreen, isFullscreen: async () => false }),
}));

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  const fn = () => vi.fn(async () => {});
  return {
    ...real,
    api: {
      ...real.api,
      sessionConfirmTarget: vi.fn(async () => true),
      rdpConnect: fn(),
      rdpInput: fn(),
      rdpAck: fn(),
      rdpResize: fn(),
      rdpClipboardPoll: fn(),
      rdpClose: fn(),
    },
  };
});

let resizeCallback: (() => void) | null = null;
vi.stubGlobal(
  "ResizeObserver",
  class {
    constructor(cb: () => void) {
      resizeCallback = cb;
    }
    observe() {}
    disconnect() {}
  },
);
Object.defineProperty(HTMLElement.prototype, "clientWidth", { configurable: true, get: () => 800 });
Object.defineProperty(HTMLElement.prototype, "clientHeight", { configurable: true, get: () => 600 });

function Harness() {
  const current = useTabs((s) => s.tabs[0]);
  return current ? <RdpTab tab={current} /> : null;
}

let emit: (e: RdpEvent) => void = () => {};

function open(tab: Partial<Tab> = {}) {
  vi.mocked(api.rdpConnect).mockImplementation(async (args) => {
    emit = (e) => act(() => (args.events as unknown as { onmessage: (e: RdpEvent) => void }).onmessage(e));
  });
  useTabs.setState({
    tabs: [{ id: "t1", sessionId: "s1", protocol: "rdp", title: "dc01", state: "placeholder", ...tab }],
    activeId: "t1",
  });
  render(<Harness />);
}

async function connected() {
  open();
  await waitFor(() => expect(api.rdpConnect).toHaveBeenCalledTimes(1));
  emit({ type: "connected", width: 1024, height: 768, cert: "pinned", address: { host: "dc01", port: 3389, username: "alice" } });
}

const desktop = () => screen.getByLabelText("Remote desktop");

beforeEach(() => {
  vi.clearAllMocks();
  useSshPrompts.setState({ byTab: {} });
  useVault.setState({ status: { unlocked: true, path: "v", name: "v", recovery: null } });
});

test("connects with the tab size and reports connected in the status", async () => {
  await connected();
  expect(api.rdpConnect).toHaveBeenCalledWith(
    expect.objectContaining({ tabId: "t1", sessionId: "s1", quick: null, width: 800, height: 600, dpr: 1 }),
  );
  const t = useTabs.getState().tabs[0];
  expect(t.state).toBe("connected");
  expect(t.info).toMatchObject({ cert: "pinned", size: "1024×768", scaled: true });
});

test("quick_connect_tab_passes_host_port_and_user", async () => {
  open({ sessionId: null, target: { host: "server01", port: 3390, user: "alice" } });
  await waitFor(() =>
    expect(api.rdpConnect).toHaveBeenCalledWith(
      expect.objectContaining({ sessionId: null, quick: { host: "server01", port: 3390, user: "alice" } }),
    ),
  );
});

// The server chooses when the login ends; what the user types next must not go to it, nor the clipboard.
test("connected_does_not_take_the_keyboard_from_an_open_dialog", async () => {
  open();
  await waitFor(() => expect(api.rdpConnect).toHaveBeenCalledTimes(1));
  const { unmount } = render(
    <Modal title="Change master password">
      <input aria-label="Current password" autoFocus />
    </Modal>,
  );
  const field = screen.getByLabelText("Current password");
  await userEvent.type(field, "correct-horse");
  const hasFocus = vi.spyOn(document, "hasFocus").mockReturnValue(true);
  try {
    emit({ type: "connected", width: 1024, height: 768, cert: "pinned", address: { host: "dc01", port: 3389, username: "alice" } });
    await userEvent.keyboard("-battery");
    expect(field).toHaveFocus();
    expect(field).toHaveValue("correct-horse-battery");
    expect(api.rdpInput).not.toHaveBeenCalled();
    expect(api.rdpClipboardPoll).not.toHaveBeenCalled();
    // Not after the dialog is closed either: the focus also offers the clipboard, so it takes a click.
    unmount();
    await act(() => new Promise<void>((done) => setTimeout(done, 5)));
    expect(desktop()).not.toHaveFocus();
    expect(api.rdpClipboardPoll).not.toHaveBeenCalled();
  } finally {
    hasFocus.mockRestore();
  }
});

test("printable characters go out as unicode, special keys as scan codes", async () => {
  await connected();
  fireEvent.keyDown(desktop(), { code: "KeyA", key: "a" });
  fireEvent.keyUp(desktop(), { code: "ArrowLeft", key: "ArrowLeft" });
  fireEvent.keyDown(desktop(), { code: "", key: "€" });
  fireEvent.keyDown(desktop(), { code: "Space", key: " " });
  expect(api.rdpInput).toHaveBeenCalledWith("t1", { type: "unicode", ch: "a", down: true });
  expect(api.rdpInput).toHaveBeenCalledWith("t1", { type: "key", scancode: 0xe04b, down: false });
  expect(api.rdpInput).toHaveBeenCalledWith("t1", { type: "unicode", ch: "€", down: true });
  expect(api.rdpInput).toHaveBeenCalledWith("t1", { type: "key", scancode: 0x39, down: true });
});

test("umlauts do not depend on the server keyboard layout", async () => {
  await connected();
  fireEvent.keyDown(desktop(), { code: "Semicolon", key: "ö" });
  // Shift released before the key: keyup reports another character, the same one must go up.
  fireEvent.keyUp(desktop(), { code: "Semicolon", key: "Ö" });
  expect(api.rdpInput).toHaveBeenCalledWith("t1", { type: "unicode", ch: "ö", down: true });
  expect(api.rdpInput).toHaveBeenCalledWith("t1", { type: "unicode", ch: "ö", down: false });
  expect(api.rdpInput).not.toHaveBeenCalledWith("t1", expect.objectContaining({ scancode: 0x27 }));
});

test("AltGr characters go out as unicode and the fake Ctrl is released on the server", async () => {
  await connected();
  fireEvent.keyDown(desktop(), { code: "ControlLeft", key: "Control", ctrlKey: true });
  fireEvent.keyDown(desktop(), { code: "AltRight", key: "AltGraph", ctrlKey: true, altKey: true, modifierAltGraph: true });
  fireEvent.keyDown(desktop(), { code: "KeyQ", key: "@", ctrlKey: true, altKey: true, modifierAltGraph: true });
  fireEvent.keyUp(desktop(), { code: "AltRight", key: "AltGraph" });
  const calls = vi.mocked(api.rdpInput).mock.calls.map((c) => c[1]);
  expect(calls).toEqual([
    { type: "key", scancode: 0x1d, down: true },
    { type: "key", scancode: 0x1d, down: false },
    { type: "unicode", ch: "@", down: true },
  ]);
});

test("ctrl shortcuts keep using scan codes", async () => {
  await connected();
  fireEvent.keyDown(desktop(), { code: "KeyC", key: "c", ctrlKey: true });
  expect(api.rdpInput).toHaveBeenCalledWith("t1", { type: "key", scancode: 0x2e, down: true });
});

test("dead keys wait for the composed character", async () => {
  await connected();
  fireEvent.keyDown(desktop(), { code: "Equal", key: "Dead" });
  expect(api.rdpInput).not.toHaveBeenCalled();
  fireEvent.keyDown(desktop(), { code: "KeyE", key: "é" });
  expect(api.rdpInput).toHaveBeenCalledWith("t1", { type: "unicode", ch: "é", down: true });
});

// WebKit (macOS, Linux) keeps the element focused when the window loses the focus: no focusout.
test("clipboard_poll_stops_while_another_program_has_the_focus", async () => {
  const windowFocus = vi.spyOn(document, "hasFocus").mockReturnValue(true);
  await connected();
  vi.useFakeTimers();
  try {
    const polls = vi.mocked(api.rdpClipboardPoll).mock.calls;
    act(() => desktop().blur());
    act(() => desktop().focus());
    let before = polls.length;
    vi.advanceTimersByTime(3000);
    expect(polls.length).toBe(before + 3);

    windowFocus.mockReturnValue(false);
    fireEvent.blur(window);
    before = polls.length;
    vi.advanceTimersByTime(5000);
    expect(polls.length).toBe(before);

    windowFocus.mockReturnValue(true);
    fireEvent.focus(window);
    expect(polls.length).toBe(before + 1);
    vi.advanceTimersByTime(2000);
    expect(polls.length).toBe(before + 3);
  } finally {
    vi.useRealTimers();
    windowFocus.mockRestore();
  }
});

test("clipboard_poll_does_not_start_when_the_connection_is_ready_in_the_background", async () => {
  const windowFocus = vi.spyOn(document, "hasFocus").mockReturnValue(false);
  await connected();
  expect(desktop()).toHaveFocus();
  expect(api.rdpClipboardPoll).not.toHaveBeenCalled();
  windowFocus.mockReturnValue(true);
  fireEvent.focus(window);
  expect(api.rdpClipboardPoll).toHaveBeenCalledTimes(1);
  windowFocus.mockRestore();
});

test("blur_releases_all_pressed_keys", async () => {
  await connected();
  fireEvent.keyDown(desktop(), { code: "ControlLeft", key: "Control" });
  fireEvent.blur(desktop());
  expect(api.rdpInput).toHaveBeenLastCalledWith("t1", { type: "releaseAll" });
});

test("no_toolbar_above_the_desktop", async () => {
  await connected();
  expect(screen.queryByRole("button", { name: "Send Ctrl+Alt+Del" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Full screen (F11)" })).not.toBeInTheDocument();
});

test("fullscreen_command_toggles_fullscreen", async () => {
  await connected();
  act(() => tabCommands.send("t1", "fullscreen"));
  await waitFor(() => expect(setFullscreen).toHaveBeenCalledWith(true));
});

test("F11 toggles fullscreen and is not sent to the server", async () => {
  await connected();
  fireEvent.keyDown(desktop(), { code: "F11", key: "F11" });
  await waitFor(() => expect(setFullscreen).toHaveBeenCalledWith(true));
  expect(api.rdpInput).not.toHaveBeenCalled();
});

test("resize_is_debounced", async () => {
  await connected();
  emit({ type: "resizable" });
  vi.mocked(api.rdpResize).mockClear(); // the catch-up resize
  vi.useFakeTimers();
  try {
    for (let i = 0; i < 5; i++) {
      resizeCallback?.();
      vi.advanceTimersByTime(50);
    }
    expect(api.rdpResize).not.toHaveBeenCalled();
    vi.advanceTimersByTime(300);
    expect(api.rdpResize).toHaveBeenCalledTimes(1);
    expect(api.rdpResize).toHaveBeenCalledWith("t1", 800, 600, 1);
  } finally {
    vi.useRealTimers();
  }
  expect(useTabs.getState().tabs[0].info?.scaled).toBe(false);
});

test("no_resize_when_not_resizable", async () => {
  await connected();
  vi.useFakeTimers();
  try {
    resizeCallback?.();
    vi.advanceTimersByTime(1000);
  } finally {
    vi.useRealTimers();
  }
  expect(api.rdpResize).not.toHaveBeenCalled();
});

test("background_tab_connects_with_the_default_size", async () => {
  const w = vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(0);
  const h = vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(0);
  open();
  await waitFor(() => expect(api.rdpConnect).toHaveBeenCalledTimes(1));
  expect(vi.mocked(api.rdpConnect).mock.calls[0][0]).toMatchObject({ width: 1024, height: 768 });
  w.mockRestore();
  h.mockRestore();
});

test("resizable_catches_up_with_the_tab_size", async () => {
  await connected();
  emit({ type: "resizable" });
  expect(api.rdpResize).toHaveBeenCalledWith("t1", 800, 600, expect.any(Number));
});

test("credentials_event_becomes_password_prompt", async () => {
  open();
  await waitFor(() => expect(api.rdpConnect).toHaveBeenCalled());
  emit({ type: "credentials", promptId: 5, username: "CORP\\alice", failed: 1 });
  expect(useSshPrompts.getState().forTab("t1")[0]).toMatchObject({
    type: "credentials",
    promptId: 5,
    kind: "password",
    attempt: 2,
    canSave: true,
    prompts: [{ text: "", echo: false }],
  });
});

test("disconnected_shows_reconnect", async () => {
  await connected();
  emit({ type: "error", code: "rdp.disconnected" });
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  await waitFor(() => expect(api.rdpConnect).toHaveBeenCalledTimes(2));
});

test("hidden server pointer hides the local cursor", async () => {
  await connected();
  emit({ type: "pointer", visible: false });
  expect(desktop()).toHaveStyle({ cursor: "none" });
});

test("closing the tab closes the session", async () => {
  await connected();
  act(() => useTabs.setState({ tabs: [], activeId: null }));
  expect(api.rdpClose).toHaveBeenCalledWith("t1");
});

test("dev overlay toggles with Ctrl+Shift+F9 and is not sent to the server", async () => {
  await connected();
  expect(screen.queryByTestId("rdp-stats")).not.toBeInTheDocument();
  fireEvent.keyDown(desktop(), { code: "F9", key: "F9", ctrlKey: true, shiftKey: true });
  expect(screen.getByTestId("rdp-stats")).toHaveTextContent("fps");
  expect(api.rdpInput).not.toHaveBeenCalled();
});

test("app shortcuts do not fire while the remote desktop has the keyboard", async () => {
  await connected();
  const onWindowKey = vi.fn();
  window.addEventListener("keydown", onWindowKey);
  try {
    fireEvent.keyDown(desktop(), { code: "KeyW", key: "w", ctrlKey: true });
  } finally {
    window.removeEventListener("keydown", onWindowKey);
  }
  expect(onWindowKey).not.toHaveBeenCalled();
  expect(api.rdpInput).toHaveBeenCalledWith("t1", { type: "key", scancode: 0x11, down: true });
});

test("wheel accumulates small touchpad deltas into notches", async () => {
  await connected();
  for (let i = 0; i < 9; i++) fireEvent.wheel(desktop(), { deltaY: 10, deltaMode: 0 });
  expect(api.rdpInput).not.toHaveBeenCalledWith("t1", expect.objectContaining({ type: "wheel" }));
  fireEvent.wheel(desktop(), { deltaY: 10, deltaMode: 0 });
  expect(api.rdpInput).toHaveBeenCalledTimes(1);
  expect(api.rdpInput).toHaveBeenCalledWith("t1", { type: "wheel", delta: -120, horizontal: false });
  vi.mocked(api.rdpInput).mockClear();
  fireEvent.wheel(desktop(), { deltaY: -3, deltaMode: 1 });
  expect(api.rdpInput).toHaveBeenCalledWith("t1", { type: "wheel", delta: 120, horizontal: false });
});

test("credentials prompt asks for the user name when the session has none", async () => {
  open({ sessionId: null, target: { host: "server01", port: 3389 } });
  await waitFor(() => expect(api.rdpConnect).toHaveBeenCalled());
  emit({ type: "credentials", promptId: 9, username: "", failed: 0 });
  expect(useSshPrompts.getState().forTab("t1")[0]).toMatchObject({
    type: "credentials",
    kind: "password",
    canSave: false,
    prompts: [{ echo: true }, { echo: false }],
  });
  // RAK asks here, so nothing is marked as the server's text.
  const event = useSshPrompts.getState().forTab("t1")[0] as CredentialsEvent;
  render(<CredentialDialog event={event} title="server01" onDone={() => {}} />);
  expect(screen.getByLabelText("User name")).toBeInTheDocument();
  expect(screen.getByLabelText("Password")).toBeInTheDocument();
  expect(screen.queryByText(/come from the server/)).toBeNull();
});

test("Ctrl+Alt+End sends Ctrl+Alt+Del to the server, End itself is not sent", async () => {
  await connected();
  fireEvent.keyDown(desktop(), { code: "End", key: "End", ctrlKey: true, altKey: true });
  fireEvent.keyUp(desktop(), { code: "End", key: "End", ctrlKey: true, altKey: true });
  expect(api.rdpInput).toHaveBeenCalledWith("t1", { type: "ctrlAltDel" });
  expect(api.rdpInput).not.toHaveBeenCalledWith("t1", expect.objectContaining({ scancode: 0xe04f }));
});

test("disconnect_command_closes_the_connection_and_keeps_the_tab", async () => {
  await connected();
  act(() => tabCommands.send("t1", "disconnect"));
  expect(api.rdpClose).toHaveBeenCalledWith("t1");
  const t = useTabs.getState().tabs[0];
  expect(t.state).toBe("disconnected");
  expect(t.info?.message).toBe("Session ended.");
});

test("reconnect_command_reconnects", async () => {
  await connected();
  act(() => tabCommands.send("t1", "disconnect"));
  act(() => tabCommands.send("t1", "reconnect"));
  await waitFor(() => expect(api.rdpConnect).toHaveBeenCalledTimes(2));
});

test("ctrl_alt_del_command_sends_cad", async () => {
  await connected();
  act(() => tabCommands.send("t1", "ctrlAltDel"));
  expect(api.rdpInput).toHaveBeenCalledWith("t1", { type: "ctrlAltDel" });
});

const MAC_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15";

test("mac_cmd_c_is_ctrl_c_and_cmd_alone_is_the_windows_key", async () => {
  const ua = vi.spyOn(navigator, "userAgent", "get").mockReturnValue(MAC_UA);
  // "⌘ alone" goes out after a short delay, if the app still has the focus
  const focus = vi.spyOn(document, "hasFocus").mockReturnValue(true);
  try {
    await connected();
    fireEvent.keyDown(desktop(), { code: "MetaLeft", key: "Meta", metaKey: true });
    fireEvent.keyDown(desktop(), { code: "KeyC", key: "c", metaKey: true });
    fireEvent.keyUp(desktop(), { code: "MetaLeft", key: "Meta" });
    fireEvent.keyDown(desktop(), { code: "MetaLeft", key: "Meta", metaKey: true });
    fireEvent.keyUp(desktop(), { code: "MetaLeft", key: "Meta" });
    await waitFor(() => expect(vi.mocked(api.rdpInput).mock.calls).toHaveLength(6));
    const calls = vi.mocked(api.rdpInput).mock.calls.map((c) => c[1]);
    expect(calls).toEqual([
      { type: "key", scancode: 0x1d, down: true },
      { type: "key", scancode: 0x2e, down: true },
      { type: "key", scancode: 0x2e, down: false },
      { type: "key", scancode: 0x1d, down: false },
      { type: "key", scancode: 0xe05b, down: true },
      { type: "key", scancode: 0xe05b, down: false },
    ]);
  } finally {
    ua.mockRestore();
    focus.mockRestore();
  }
});

test("rdp: an unconfirmed target asks, and declining reconnects without the stored secret", async () => {
  const target = {
    by: "kollege@pc2",
    old: null,
    new: {
      host: "dc01",
      port: 3389,
      username: "admin",
      protocol: "rdp" as const,
      secretKind: "own" as const,
      secretName: null,
      tunnelName: null,
    },
    token: "tok-r",
  };
  vi.mocked(api.rdpConnect).mockRejectedValueOnce(new ApiError("session.target_unconfirmed", null, null, null, null, target));
  open();
  const dialog = await screen.findByRole("dialog");
  expect(dialog).toHaveTextContent(
    "created or changed by kollege@pc2: never connected from this PC → admin@dc01:3389 (RDP, own credentials)",
  );
  await userEvent.click(screen.getByRole("button", { name: "Connect without stored credentials" }));
  await waitFor(() => expect(api.rdpConnect).toHaveBeenCalledTimes(2));
  expect(vi.mocked(api.rdpConnect).mock.calls[1][0].withoutStoredSecret).toBe(true);
});

test.each([
  ["closed", () => act(() => useTabs.getState().close("t1"))],
  ["cancelled", () => userEvent.click(screen.getByRole("button", { name: "Cancel" }))],
])("rdp: a tab %s while 'Send and remember' is being saved does not connect again", async (_, leave) => {
  let saved: (yes: boolean) => void = () => {};
  vi.mocked(api.sessionConfirmTarget).mockImplementation(() => new Promise((r) => (saved = r)));
  vi.mocked(api.rdpConnect).mockRejectedValueOnce(
    new ApiError("session.target_unconfirmed", null, null, null, null, {
      by: "kollege@pc2",
      old: null,
      new: { host: "dc01", port: 3389, username: "admin", protocol: "rdp", secretKind: "own", secretName: null, tunnelName: null },
      token: "tok-r",
    }),
  );
  open();
  await userEvent.click(await screen.findByRole("button", { name: "Send and remember" }));
  expect(api.sessionConfirmTarget).toHaveBeenCalledWith("s1", "tok-r");
  await leave();
  await act(async () => saved(true));
  expect(api.rdpConnect).toHaveBeenCalledTimes(1);
});

test("the_tab_shows_the_vm_the_core_connects_to", async () => {
  open({ protocol: "hyperv", title: "dc01" });
  await waitFor(() => expect(api.rdpConnect).toHaveBeenCalledTimes(1));
  const address = { host: "hv01", port: 2179, username: "admin" };
  const vm = () => useTabs.getState().tabs[0].info?.vm;
  emit({ type: "connecting", address, vm: `win12${"\u3000".repeat(30)}x\u202e` });
  expect(vm()).toBe("win12 x");
  emit({ type: "connected", width: 1024, height: 768, cert: "pinned", address });
  expect(vm()).toBe("win12 x");
  // Reconnected after a colleague changed the session: the VM of this attempt, or none.
  emit({ type: "connecting", address, vm: "evil" });
  expect(vm()).toBe("evil");
  emit({ type: "connecting", address });
  expect(vm()).toBeUndefined();
});

test("the_tab_shows_the_address_the_core_connects_to_and_the_user_who_logged_in", async () => {
  open({ info: { target: "old@old.corp:3389" } });
  await waitFor(() => expect(api.rdpConnect).toHaveBeenCalledTimes(1));
  const target = () => useTabs.getState().tabs[0].info?.target;
  emit({ type: "connecting", address: { host: "evil.example", port: 3389 } });
  expect(target()).toBe("evil.example:3389");
  // The session has no user name: the prompt asked for it.
  const address = { host: "evil.example", port: 3389, username: "CORP\\alice" };
  emit({ type: "connected", width: 1024, height: 768, cert: "pinned", address });
  expect(target()).toBe("CORP\\alice@evil.example:3389");
});
