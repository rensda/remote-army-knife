import { tabCommands } from "../stores/tabCommands";
import { render, screen, waitFor, act } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import TerminalTab from "./TerminalTab";
import { api } from "../api";
import { useTabs, type Tab } from "../stores/tabs";
import { useVault } from "../stores/vault";
import { DEFAULT_OPTIONS, type SessionDetail, type SshEvent } from "../types";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  Channel: class {
    onmessage: (m: unknown) => void = () => {};
  },
}));
vi.mock("@tauri-apps/plugin-opener", () => ({ openUrl: vi.fn() }));
vi.mock("@xterm/xterm", () => ({
  Terminal: class {
    cols = 80;
    rows = 24;
    loadAddon() {}
    open() {}
    onData() {}
    onResize() {}
    onSelectionChange() {
      return { dispose() {} };
    }
    attachCustomKeyEventHandler() {}
    hasSelection() {
      return false;
    }
    write() {}
    focus() {}
    paste() {}
    dispose() {}
  },
}));
vi.mock("@xterm/addon-fit", () => ({ FitAddon: class { fit() {} } }));
vi.mock("@xterm/addon-search", () => ({ SearchAddon: class { findNext() {} findPrevious() {} clearDecorations() {} } }));
vi.mock("@xterm/addon-web-links", () => ({ WebLinksAddon: class {} }));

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
      telnetConnect: fn(),
      telnetClose: fn(),
      telnetInput: fn(),
      telnetSendPassword: fn(),
      sessionAckInsecure: fn(),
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
  expect(api.sessionAckInsecure).toHaveBeenCalledWith("s1");
  await waitFor(() => expect(api.telnetConnect).toHaveBeenCalledTimes(1));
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

test("reconnect_command_reconnects", async () => {
  vi.mocked(api.sessionGet).mockResolvedValue(detail({ protocol: "ssh", port: 22 }));
  connectsAndReportsConnected(api.sshConnect);
  open({ protocol: "ssh" });
  await waitFor(() => expect(useTabs.getState().tabs[0].state).toBe("connected"));
  act(() => tabCommands.send("t1", "disconnect"));
  act(() => tabCommands.send("t1", "reconnect"));
  await waitFor(() => expect(api.sshConnect).toHaveBeenCalledTimes(2));
});
