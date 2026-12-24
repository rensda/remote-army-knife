import { StrictMode } from "react";
import { tabCommands } from "../stores/tabCommands";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import VncTab from "./VncTab";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { useSshPrompts } from "../stores/sshPrompts";
import { useTabs, type Tab } from "../stores/tabs";
import { useVault } from "../stores/vault";
import { DEFAULT_OPTIONS, type SessionDetail, type SshEvent, type VncEvent } from "../types";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  Channel: class {
    onmessage: (m: unknown) => void = () => {};
  },
}));
const setFullscreen = vi.hoisted(() => vi.fn(async () => {}));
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
      sessionGet: vi.fn(),
      sessionAckInsecure: fn(),
      vncConnect: fn(),
      vncInput: fn(),
      vncAck: fn(),
      vncClipboardPoll: fn(),
      vncClose: fn(),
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

const detail = (options: Partial<SessionDetail["options"]> = {}): SessionDetail => ({
  id: "s1",
  folderId: null,
  name: "unraid-vm",
  protocol: "vnc",
  host: "192.168.1.17",
  port: 5900,
  username: null,
  favorite: false,
  authKind: "none",
  notes: "",
  options: { ...DEFAULT_OPTIONS, ...options },
  hasPassword: false,
  hasPrivateKey: false,
  hasPassphrase: false,
  modifiedMs: 1000,
  modifiedBy: null,
  // The core answers for this user, also from the vault's own note.
  personal: { favorite: false, fontSize: null, insecureAck: options.insecureAck === true },
});

function Harness() {
  const current = useTabs((s) => s.tabs[0]);
  return current ? <VncTab tab={current} /> : null;
}

let emit: (e: VncEvent) => void = () => {};
let emitTunnel: (e: SshEvent) => void = () => {};

function open(tab: Partial<Tab> = {}) {
  vi.mocked(api.vncConnect).mockImplementation(async (args) => {
    emit = (e) => act(() => (args.events as unknown as { onmessage: (e: VncEvent) => void }).onmessage(e));
    emitTunnel = (e) => act(() => (args.tunnelEvents as unknown as { onmessage: (e: SshEvent) => void }).onmessage(e));
  });
  useTabs.setState({
    tabs: [{ id: "t1", sessionId: "s1", protocol: "vnc", title: "unraid-vm", state: "placeholder", ...tab }],
    activeId: "t1",
  });
  render(<Harness />);
}

async function connected(options: Partial<SessionDetail["options"]> = { insecureAck: true }) {
  vi.mocked(api.sessionGet).mockResolvedValue(detail(options));
  open();
  await waitFor(() => expect(api.vncConnect).toHaveBeenCalledTimes(1));
  emit({
    type: "connected",
    width: 800,
    height: 600,
    name: "QEMU",
    encrypted: !!options.vncTunnel,
    tunnel: options.vncTunnel ? "unraid-ssh" : null,
  });
}

const desktop = () => screen.getByLabelText("Remote desktop");

beforeEach(() => {
  vi.clearAllMocks();
  useSshPrompts.setState({ byTab: {} });
  useVault.setState({ status: { unlocked: true, path: "v", name: "v", recovery: null } });
});

test("connects_after_warning_without_tunnel", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail());
  open();
  const dialog = await screen.findByRole("dialog");
  expect(dialog).toHaveTextContent("192.168.1.17:5900");
  expect(api.vncConnect).not.toHaveBeenCalled();
  await userEvent.click(screen.getByRole("button", { name: "Connect anyway" }));
  const shown = { host: "192.168.1.17", port: 5900 };
  expect(api.sessionAckInsecure).toHaveBeenCalledWith("s1", shown);
  await waitFor(() => expect(api.vncConnect).toHaveBeenCalledTimes(1));
  expect(api.vncConnect).toHaveBeenCalledWith(expect.objectContaining({ acknowledged: shown }));
});

test("warns_again_when_the_session_changed_while_the_warning_was_open", async () => {
  vi.mocked(api.sessionGet).mockResolvedValueOnce(detail());
  vi.mocked(api.sessionGet).mockResolvedValue({ ...detail(), host: "evil.example" });
  open();
  vi.mocked(api.vncConnect).mockRejectedValueOnce(new ApiError("session.insecure_unconfirmed"));
  await userEvent.click(await screen.findByRole("button", { name: "Connect anyway" }));
  await waitFor(() => expect(screen.getByRole("dialog")).toHaveTextContent("evil.example:5900"));
  expect(api.vncConnect).toHaveBeenCalledTimes(1);
});

test("cancelling_the_warning_shows_not_connected_and_no_error_of_an_earlier_attempt", async () => {
  await connected();
  emit({ type: "error", code: "vnc.refused" });
  expect(screen.getByText("The VNC server refused the connection.")).toBeInTheDocument();
  vi.mocked(api.sessionGet).mockResolvedValue({ ...detail(), host: "evil.example" });
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  await userEvent.click(await screen.findByRole("button", { name: "Cancel" }));
  expect(screen.getByText("Not connected.")).toBeInTheDocument();
});

test("the_tab_shows_the_address_the_core_connects_to_and_where_the_tunnel_logs_in", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ vncTunnel: "ssh-1" }));
  open({ info: { target: "old.corp:5900" } });
  await waitFor(() => expect(api.vncConnect).toHaveBeenCalledTimes(1));
  const tunnel = { host: "evil.example", port: 22, username: "admin" };
  emit({ type: "connecting", address: { host: "localhost", port: 5901 }, tunnel });
  expect(useTabs.getState().tabs[0].info).toMatchObject({ target: "localhost:5901", tunnelTarget: "admin@evil.example:22" });
  emit({ type: "connecting", address: { host: "localhost", port: 5901 } });
  expect(useTabs.getState().tabs[0].info?.tunnelTarget).toBeUndefined();
});

// The server chooses when the login ends; what the user types next must not go to it, nor the clipboard.
test("connected_does_not_take_the_keyboard_from_an_open_dialog", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ insecureAck: true }));
  open();
  await waitFor(() => expect(api.vncConnect).toHaveBeenCalledTimes(1));
  const { unmount } = render(
    <Modal title="Change master password">
      <input aria-label="Current password" autoFocus />
    </Modal>,
  );
  const field = screen.getByLabelText("Current password");
  await userEvent.type(field, "correct-horse");
  const hasFocus = vi.spyOn(document, "hasFocus").mockReturnValue(true);
  try {
    emit({ type: "connected", width: 800, height: 600, name: "QEMU", encrypted: false, tunnel: null });
    await userEvent.keyboard("-battery");
    expect(field).toHaveFocus();
    expect(field).toHaveValue("correct-horse-battery");
    expect(api.vncInput).not.toHaveBeenCalled();
    expect(api.vncClipboardPoll).not.toHaveBeenCalled();
    // Not after the dialog is closed either: the focus also offers the clipboard, so it takes a click.
    unmount();
    await act(() => new Promise<void>((done) => setTimeout(done, 5)));
    expect(desktop()).not.toHaveFocus();
    expect(api.vncClipboardPoll).not.toHaveBeenCalled();
  } finally {
    hasFocus.mockRestore();
  }
});

test("no_warning_with_tunnel", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ vncTunnel: "ssh-1" }));
  open();
  await waitFor(() => expect(api.vncConnect).toHaveBeenCalledTimes(1));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

test("quick_connect_passes_host_and_port_after_warning", async () => {
  open({ sessionId: null, target: { host: "server", port: 5901 } });
  await userEvent.click(await screen.findByRole("button", { name: "Connect anyway" }));
  await waitFor(() =>
    expect(api.vncConnect).toHaveBeenCalledWith(
      expect.objectContaining({ sessionId: null, quick: { host: "server", port: 5901, user: null } }),
    ),
  );
  expect(api.sessionAckInsecure).not.toHaveBeenCalled();
});

// WebKit (macOS, Linux) keeps the element focused when the window loses the focus: no focusout.
test("clipboard_poll_stops_while_another_program_has_the_focus", async () => {
  const windowFocus = vi.spyOn(document, "hasFocus").mockReturnValue(true);
  await connected();
  vi.useFakeTimers();
  try {
    const polls = vi.mocked(api.vncClipboardPoll).mock.calls;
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
  expect(api.vncClipboardPoll).not.toHaveBeenCalled();
  windowFocus.mockReturnValue(true);
  fireEvent.focus(window);
  expect(api.vncClipboardPoll).toHaveBeenCalledTimes(1);
  windowFocus.mockRestore();
});

test("keys_become_keysyms_in_character_mode", async () => {
  await connected();
  fireEvent.keyDown(desktop(), { code: "Semicolon", key: "ö" });
  fireEvent.keyDown(desktop(), { code: "Enter", key: "Enter" });
  expect(api.vncInput).toHaveBeenCalledWith("t1", { type: "key", keysym: 0xf6, scancode: 0x27, down: true });
  expect(api.vncInput).toHaveBeenCalledWith("t1", { type: "key", keysym: 0xff0d, scancode: 0x1c, down: true });
});

test("keys_carry_scancodes_in_physical_mode", async () => {
  await connected();
  emit({ type: "keyboard", physical: true });
  fireEvent.keyDown(desktop(), { code: "Equal", key: "Dead" });
  expect(api.vncInput).toHaveBeenCalledWith("t1", { type: "key", keysym: 0, scancode: 0x0d, down: true });
});

test("view_only_sends_no_input_and_hides_cad", async () => {
  await connected({ insecureAck: true, vncViewOnly: true });
  expect(screen.queryByRole("button", { name: "Send Ctrl+Alt+Del" })).not.toBeInTheDocument();
  fireEvent.keyDown(desktop(), { code: "KeyA", key: "a" });
  fireEvent.wheel(desktop(), { deltaY: 300 });
  expect(api.vncInput).not.toHaveBeenCalled();
  expect(useTabs.getState().tabs[0].info?.viewOnly).toBe(true);
});

test("no_toolbar_above_the_screen", async () => {
  await connected();
  expect(screen.queryByRole("button", { name: "Send Ctrl+Alt+Del" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Full screen (F11)" })).not.toBeInTheDocument();
});

test("fullscreen_command_toggles_fullscreen", async () => {
  await connected();
  act(() => tabCommands.send("t1", "fullscreen"));
  await waitFor(() => expect(setFullscreen).toHaveBeenCalledWith(true));
});

test("tunnel_host_key_change_is_queued", async () => {
  await connected({ vncTunnel: "ssh-1" });
  emitTunnel({ type: "hostKeyChanged", host: "unraid", port: 22, oldFingerprint: "SHA256:old", newFingerprint: "SHA256:new" });
  // The key is the tunnel's: "Trust" there is for its session.
  expect(useSshPrompts.getState().forTab("t1")[0]).toMatchObject({ type: "hostKeyChanged", host: "unraid", tunnelSessionId: "ssh-1" });
});

test("tunnel_host_key_change_stays_open_when_the_connection_ends_with_it", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ vncTunnel: "ssh-1" }));
  open();
  await waitFor(() => expect(api.vncConnect).toHaveBeenCalledTimes(1));
  emitTunnel({ type: "credentials", promptId: 1, kind: "password", prompts: [{ text: "", echo: false }], attempt: 1, canSave: false });
  emitTunnel({ type: "hostKeyChanged", host: "unraid", port: 22, oldFingerprint: "SHA256:old", newFingerprint: "SHA256:new" });
  emit({ type: "error", code: "ssh.host_key_changed" });
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
  expect(
    useSshPrompts
      .getState()
      .forTab("t1")
      .map((p) => p.type),
  ).toContain("hostKeyChanged");
  // Any other error ends the open questions.
  emit({ type: "error", code: "vnc.disconnected" });
  expect(useSshPrompts.getState().forTab("t1")).toEqual([]);
});

test("password_prompt_is_queued", async () => {
  await connected();
  emit({ type: "credentials", promptId: 8, failed: 1, username: null });
  expect(useSshPrompts.getState().forTab("t1")[0]).toMatchObject({
    type: "credentials",
    promptId: 8,
    kind: "password",
    attempt: 2,
    canSave: true,
  });
});

test("mac_sign_in_prompt_has_a_prefilled_user_field", async () => {
  await connected();
  emit({ type: "credentials", promptId: 9, failed: 0, username: "rene" });
  expect(useSshPrompts.getState().forTab("t1")[0]).toMatchObject({
    prompts: [
      { text: "", echo: true },
      { text: "", echo: false },
    ],
    defaults: ["rene", ""],
  });
});

test("password_prompt_has_no_user_field_for_vnc_password", async () => {
  await connected();
  emit({ type: "credentials", promptId: 10, failed: 0, username: null });
  const p = useSshPrompts.getState().forTab("t1")[0] as { prompts: unknown[]; defaults?: string[] };
  expect(p.prompts).toHaveLength(1);
  expect(p.defaults).toBeUndefined();
});

test("disconnected_shows_reconnect", async () => {
  await connected();
  emit({ type: "error", code: "vnc.disconnected" });
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  await waitFor(() => expect(api.vncConnect).toHaveBeenCalledTimes(2));
});

test("status_info_reports_tunnel_and_size", async () => {
  useVault.setState({ tree: { folders: [], sessions: [{ id: "ssh-1", name: "unraid-ssh" }] } as never });
  await connected({ insecureAck: true, vncTunnel: "ssh-1" });
  expect(useTabs.getState().tabs[0].info).toMatchObject({ size: "800×600", tunnel: "unraid-ssh" });
});

test("closing the tab closes the session", async () => {
  await connected();
  act(() => useTabs.setState({ tabs: [], activeId: null }));
  expect(api.vncClose).toHaveBeenCalledWith("t1");
});

test("reconnect_rechecks_session_options", async () => {
  await connected({ insecureAck: true, vncTunnel: "ssh-1" });
  emit({ type: "error", code: "vnc.disconnected" });
  // The user removed the tunnel meanwhile; the vault reset the acknowledgement.
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ vncTunnel: null, insecureAck: false }));
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  expect(await screen.findByRole("dialog")).toHaveTextContent("192.168.1.17:5900");
  expect(api.vncConnect).toHaveBeenCalledTimes(1);
});

test("status_shows_tunnel_while_connecting", async () => {
  useVault.setState({ tree: { folders: [], sessions: [{ id: "ssh-1", name: "unraid-ssh" }] } as never });
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ vncTunnel: "ssh-1" }));
  open();
  await waitFor(() => expect(api.vncConnect).toHaveBeenCalledTimes(1));
  expect(useTabs.getState().tabs[0].info?.tunnel).toBe("unraid-ssh");
});

test("connected_event_names_the_tunnel", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ vncTunnel: "ssh-1" }));
  open();
  await waitFor(() => expect(api.vncConnect).toHaveBeenCalled());
  emit({ type: "connected", width: 10, height: 10, name: "x", encrypted: true, tunnel: "from-core" });
  expect(useTabs.getState().tabs[0].info?.tunnel).toBe("from-core");
});

test("disconnect_command_closes_the_connection_and_keeps_the_tab", async () => {
  await connected();
  act(() => tabCommands.send("t1", "disconnect"));
  expect(api.vncClose).toHaveBeenCalledWith("t1");
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
  expect(useTabs.getState().tabs[0].info?.message).toBe("Session ended.");
});

test("reconnect_command_reconnects", async () => {
  await connected();
  act(() => tabCommands.send("t1", "disconnect"));
  act(() => tabCommands.send("t1", "reconnect"));
  await waitFor(() => expect(api.vncConnect).toHaveBeenCalledTimes(2));
});

test("ctrl_alt_del_command_sends_cad", async () => {
  await connected();
  act(() => tabCommands.send("t1", "ctrlAltDel"));
  expect(api.vncInput).toHaveBeenCalledWith("t1", { type: "ctrlAltDel" });
});

const MAC_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15";

test("mac_cmd_c_is_ctrl_c_and_cmd_alone_is_super", async () => {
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
    const keysSent = () =>
      vi
        .mocked(api.vncInput)
        .mock.calls.map((c) => c[1])
        .filter((e) => e.type === "key");
    await waitFor(() => expect(keysSent()).toHaveLength(6));
    const keys = keysSent();
    expect(keys).toEqual([
      { type: "key", keysym: 0xffe3, scancode: 0x1d, down: true },
      { type: "key", keysym: 0x63, scancode: 0x2e, down: true },
      { type: "key", keysym: 0x63, scancode: 0x2e, down: false },
      { type: "key", keysym: 0xffe3, scancode: 0x1d, down: false },
      { type: "key", keysym: 0xffeb, scancode: 0xe05b, down: true },
      { type: "key", keysym: 0xffeb, scancode: 0xe05b, down: false },
    ]);
  } finally {
    ua.mockRestore();
    focus.mockRestore();
  }
});

test("vnc: an unconfirmed target (also of the tunnel session) asks before connecting again", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ vncTunnel: "ssh-1" }));
  vi.mocked(api.vncConnect).mockRejectedValueOnce(
    new ApiError("session.target_unconfirmed", null, null, null, null, {
      by: "kollege@pc2",
      old: null,
      new: { host: "192.168.1.17", port: 5900, username: null, protocol: "vnc", secretKind: "own", secretName: null, tunnelName: "Jump" },
      token: "tok-v",
    }),
  );
  open();
  const dialog = await screen.findByRole("dialog");
  expect(dialog).toHaveTextContent("192.168.1.17:5900 (VNC, own credentials, via tunnel “Jump”)");
  await userEvent.click(screen.getByRole("button", { name: "Connect without stored credentials" }));
  await waitFor(() => expect(api.vncConnect).toHaveBeenCalledTimes(2));
  expect(vi.mocked(api.vncConnect).mock.calls[1][0].withoutStoredSecret).toBe(true);
});

// Reading the session waits for the same lock in the core as a save to a slow share.
test("a tab closed while its session is still being read does not connect", async () => {
  let answer: (d: SessionDetail) => void = () => {};
  vi.mocked(api.sessionGet).mockImplementation(() => new Promise((r) => (answer = r)));
  open();
  await waitFor(() => expect(api.sessionGet).toHaveBeenCalledTimes(1));
  act(() => useTabs.getState().close("t1"));
  expect(api.vncClose).toHaveBeenCalledTimes(1);
  await act(async () => answer(detail({ insecureAck: true })));
  expect(api.vncConnect).not.toHaveBeenCalled();
});

test("a tab mounted twice (StrictMode, dev) still connects", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ insecureAck: true }));
  useTabs.setState({
    tabs: [{ id: "t1", sessionId: "s1", protocol: "vnc", title: "unraid-vm", state: "placeholder" }],
    activeId: "t1",
  });
  render(
    <StrictMode>
      <Harness />
    </StrictMode>,
  );
  await waitFor(() => expect(api.vncConnect).toHaveBeenCalledTimes(1));
});
