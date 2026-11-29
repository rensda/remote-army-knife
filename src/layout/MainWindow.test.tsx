import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import MainWindow from "./MainWindow";
import { useVault } from "../stores/vault";
import { api } from "../api";
import { useTabs } from "../stores/tabs";

vi.mock("@tauri-apps/api/window", () => ({
  getCurrentWindow: () => ({ close: vi.fn(), setFullscreen: vi.fn(), isFullscreen: async () => false }),
}));
vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async () => null),
  Channel: class {
    onmessage: (m: unknown) => void = () => {};
  },
}));
vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      autolockRemaining: vi.fn(async () => null),
      credentialsList: vi.fn(async () => []),
      credentialMergeCandidates: vi.fn(async () => []),
      openTabWindow: vi.fn(async () => {}),
    },
  };
});

test("locking closes open dialogs", async () => {
  useVault.setState({
    status: { unlocked: true, path: "C:\v\main.rmvault", name: "main", recovery: null },
    tree: { folders: [], sessions: [] },
    settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
  });
  const { rerender } = render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  await userEvent.click(screen.getByRole("menuitem", { name: "Tools" }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Settings…" }));
  expect(screen.getByRole("dialog", { name: "Settings" })).toBeInTheDocument();
  rerender(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} locked />);
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

test("tools_menu_opens_the_credentials_dialog", async () => {
  useVault.setState({
    status: { unlocked: true, path: "main.rmvault", name: "main", recovery: null },
    tree: { folders: [], sessions: [] },
    settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
  });
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  await userEvent.click(screen.getByRole("menuitem", { name: "Tools" }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Credentials…" }));
  expect(await screen.findByRole("dialog", { name: "Credentials" })).toBeInTheDocument();
});

vi.stubGlobal(
  "ResizeObserver",
  class {
    observe() {}
    disconnect() {}
  },
);

function withTabs(n: number, state: "connected" | "disconnected" = "connected") {
  useVault.setState({
    status: { unlocked: true, path: "main.rmvault", name: "main", recovery: null },
    tree: { folders: [], sessions: [] },
    settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
  });
  useTabs.setState({
    tabs: Array.from({ length: n }, (_, i) => ({
      id: `t${i}`,
      sessionId: null,
      protocol: "rdp" as const,
      title: `dc0${i}`,
      state,
      target: { host: `dc0${i}`, port: 3389 },
    })),
    activeId: "t0",
  });
}

test("close_others_asks_when_more_than_one_connected_tab_is_affected", async () => {
  withTabs(3);
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  fireEvent.contextMenu(screen.getByRole("tab", { name: /dc00/ }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Close other tabs" }));
  expect(useTabs.getState().tabs).toHaveLength(3);
  await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Yes" }));
  expect(useTabs.getState().tabs.map((x) => x.id)).toEqual(["t0"]);
});

test("close_others_without_question_for_one_connected_tab", async () => {
  withTabs(2);
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  fireEvent.contextMenu(screen.getByRole("tab", { name: /dc00/ }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Close other tabs" }));
  expect(useTabs.getState().tabs.map((x) => x.id)).toEqual(["t0"]);
});

test("duplicate_opens_a_second_tab_of_the_same_session", async () => {
  withTabs(1, "disconnected");
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  fireEvent.contextMenu(screen.getByRole("tab", { name: /dc00/ }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Duplicate" }));
  const tabs = useTabs.getState().tabs;
  expect(tabs).toHaveLength(2);
  expect(tabs[1]).toMatchObject({ protocol: "rdp", title: "dc00", target: { host: "dc00", port: 3389 } });
  expect(tabs[1].id).not.toBe("t0");
});

test("open_in_new_window_moves_the_tab_to_its_own_window", async () => {
  withTabs(2);
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  fireEvent.contextMenu(screen.getByRole("tab", { name: /dc01/ }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Open in new window" }));
  expect(api.openTabWindow).toHaveBeenCalledWith({
    protocol: "rdp",
    title: "dc01",
    sessionId: null,
    target: { host: "dc01", port: 3389 },
  });
  await waitFor(() => expect(useTabs.getState().tabs.map((x) => x.id)).toEqual(["t0"]));
});
