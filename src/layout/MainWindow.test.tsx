import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import MainWindow from "./MainWindow";
import { useVault } from "../stores/vault";
import { api } from "../api";
import { useSshPrompts } from "../stores/sshPrompts";
import { useTabs } from "../stores/tabs";
import i18n from "i18next";
import { listen } from "@tauri-apps/api/event";
import { __resetAppMenuForTests, listenAppMenu } from "../lib/appMenu";
import type { AppMenuModel } from "../types";

const winState = vi.hoisted(() => ({ fullscreen: false }));
vi.mock("@tauri-apps/api/window", () => ({
  getCurrentWindow: () => ({
    close: vi.fn(),
    setFullscreen: vi.fn(),
    isFullscreen: async () => winState.fullscreen,
  }),
}));
vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async () => null),
  Channel: class {
    onmessage: (m: unknown) => void = () => {};
  },
}));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));
vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      autolockRemaining: vi.fn(async () => null),
      buildInfo: vi.fn(async () => ({ testBuild: false })),
      credentialsList: vi.fn(async () => []),
      appMenuSet: vi.fn(async () => {}),
      updateCheck: vi.fn(async () => ({
        status: "upToDate",
        current: "1.3.0",
        version: null,
        released: null,
        notes: null,
        action: null,
      })),
      credentialMergeCandidates: vi.fn(async () => []),
      openTabWindow: vi.fn(async () => {}),
      sessionSetFavorite: vi.fn(async () => {}),
      treeCollapsed: vi.fn(async () => [] as string[]),
      auditList: vi.fn(async () => []),
      auditWho: vi.fn(async () => []),
      treeSetCollapsed: vi.fn(async () => {}),
      sessionGet: vi.fn(),
      vaultPickNew: vi.fn(),
      vaultExport: vi.fn(async () => {}),
      sessionSave: vi.fn(),
      vncConnect: vi.fn(async () => {}),
      vncClose: vi.fn(async () => {}),
      vaultRestoreCancel: vi.fn(async () => {}),
      sessionsExport: vi.fn(async () => {}),
      sessionsImportPreview: vi.fn(async () => ({
        created: 1,
        changed: 0,
        deleted: [],
        unchanged: 0,
        changes: [],
        warnings: [],
        errors: [],
        token: "t",
      })),
    },
  };
});

test("locking closes open dialogs", async () => {
  useVault.setState({
    status: { unlocked: true, path: "C:\\v\\main.rmvault", name: "main", recovery: null },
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

test("close_others_does_not_count_ping_tabs_as_live_connections", async () => {
  withTabs(2);
  useTabs.setState({
    tabs: [
      ...useTabs.getState().tabs,
      { id: "p", sessionId: "s1", protocol: "rdp", kind: "ping", title: "Ping: dc01", state: "connected" },
    ],
  });
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  fireEvent.contextMenu(screen.getByRole("tab", { name: /dc00/ }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Close other tabs" }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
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

test("a_duplicate_does_not_take_over_an_address_the_session_no_longer_has", async () => {
  withTabs(1, "disconnected");
  const s = { id: "s1", folderId: null, name: "web01", protocol: "vnc" as const, port: 5900, username: "admin" };
  useVault.setState({
    // A colleague changed the host after the tab connected.
    tree: { folders: [], sessions: [{ ...s, host: "evil.example", favorite: false, authKind: "none" }] },
  });
  useTabs.setState({
    tabs: [{ id: "t0", sessionId: "s1", protocol: "vnc", title: "web01", state: "connected", info: { target: "admin@web01.corp:5900" } }],
  });
  vi.mocked(api.sessionGet).mockReturnValue(new Promise(() => {}));
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  fireEvent.contextMenu(screen.getByRole("tab", { name: /web01/ }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Duplicate" }));
  expect(useTabs.getState().tabs.map((x) => x.info?.target)).toEqual(["admin@web01.corp:5900", "admin@evil.example:5900"]);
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

test("session_menu_connects_in_a_new_window_without_a_tab_here", async () => {
  useVault.setState({
    status: { unlocked: true, path: "main.rmvault", name: "main", recovery: null },
    tree: {
      folders: [],
      sessions: [
        {
          id: "s1",
          folderId: null,
          name: "Testserver",
          protocol: "rdp",
          host: "dc01",
          port: 3389,
          username: "admin",
          favorite: false,
          authKind: "password",
        },
      ],
    },
    settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
  });
  useTabs.setState({ tabs: [], activeId: null });
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  fireEvent.contextMenu(screen.getByText("Testserver"));
  await userEvent.click(screen.getByRole("menuitem", { name: "Connect in new window" }));
  expect(api.openTabWindow).toHaveBeenCalledWith({ protocol: "rdp", title: "Testserver", sessionId: "s1", target: null });
  expect(useTabs.getState().tabs).toHaveLength(0);
});

function ownWindowSession() {
  useVault.setState({
    status: { unlocked: true, path: "v", name: "v", recovery: null },
    tree: {
      folders: [],
      sessions: [
        {
          id: "s2",
          folderId: null,
          name: "Jumphost",
          protocol: "rdp",
          host: "jh",
          port: 3389,
          username: "root",
          favorite: false,
          authKind: "password",
          openInWindow: true,
        },
      ],
    },
    settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
  });
  useTabs.setState({ tabs: [], activeId: null });
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
}

test("session_set_to_its_own_window_opens_there_on_double_click", async () => {
  ownWindowSession();
  fireEvent.doubleClick(screen.getByText("Jumphost"));
  await waitFor(() =>
    expect(api.openTabWindow).toHaveBeenCalledWith({ protocol: "rdp", title: "Jumphost", sessionId: "s2", target: null }),
  );
  expect(useTabs.getState().tabs).toHaveLength(0);
});

test("session_set_to_its_own_window_can_still_connect_here", async () => {
  ownWindowSession();
  fireEvent.contextMenu(screen.getByText("Jumphost"));
  expect(screen.queryByRole("menuitem", { name: "Connect in new window" })).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole("menuitem", { name: "Connect in this window" }));
  expect(api.openTabWindow).not.toHaveBeenCalled();
  expect(useTabs.getState().tabs).toHaveLength(1);
});

describe("mac shortcuts", () => {
  const key = (init: KeyboardEventInit) => fireEvent.keyDown(window, init);
  beforeEach(() => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15");
  });
  afterEach(() => vi.restoreAllMocks());

  test("command_l_locks_but_ctrl_l_does_nothing", () => {
    withTabs(1);
    const lock = vi.fn();
    useVault.setState({ lock });
    render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
    key({ key: "l", ctrlKey: true });
    expect(lock).not.toHaveBeenCalled();
    key({ key: "l", metaKey: true });
    expect(lock).toHaveBeenCalledTimes(1);
  });

  test("command_w_closes_the_tab_ctrl_w_does_not", () => {
    withTabs(2);
    render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
    key({ key: "w", ctrlKey: true });
    expect(useTabs.getState().tabs).toHaveLength(2);
    key({ key: "w", metaKey: true });
    expect(useTabs.getState().tabs).toHaveLength(1);
  });

  test("ctrl_tab_switches_tabs", () => {
    withTabs(3);
    render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
    key({ key: "Tab", ctrlKey: true });
    expect(useTabs.getState().activeId).toBe("t1");
    key({ key: "Tab", ctrlKey: true, shiftKey: true });
    expect(useTabs.getState().activeId).toBe("t0");
  });
});

test("favorite_toggle_uses_the_personal_command", async () => {
  useVault.setState({
    status: { unlocked: true, path: "v", name: "v", recovery: null },
    tree: {
      folders: [],
      sessions: [
        {
          id: "s1",
          folderId: null,
          name: "Testserver",
          protocol: "rdp",
          host: "dc01",
          port: 3389,
          username: "admin",
          favorite: false,
          authKind: "password",
        },
      ],
    },
    settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
  });
  useTabs.setState({ tabs: [], activeId: null });
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  fireEvent.contextMenu(screen.getByText("Testserver"));
  await userEvent.click(screen.getByRole("menuitem", { name: "☆ Favourite" }));
  await waitFor(() => expect(api.sessionSetFavorite).toHaveBeenCalledWith("s1", true));
  expect(api.sessionGet).not.toHaveBeenCalled();
  expect(api.sessionSave).not.toHaveBeenCalled();
});

test("the_weak_password_hint_opens_the_change_password_dialog", async () => {
  useVault.setState({
    status: { unlocked: true, path: "C:\\v\\main.rmvault", name: "main", recovery: null },
    tree: { folders: [], sessions: [] },
    settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
    weakPassword: true,
  });
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  await userEvent.click(screen.getByRole("button", { name: "Change password" }));
  expect(screen.getByRole("dialog", { name: "Change master password" })).toBeInTheDocument();
  useVault.setState({ weakPassword: false });
});

test("says that biometric unlock was turned off, until dismissed", async () => {
  withTabs(0);
  useVault.setState({ biometricOff: "touchId" });
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  const notice = screen.getByText(/^Touch ID unlock is turned off for this vault/).closest<HTMLElement>(".notice")!;
  await userEvent.click(within(notice).getByRole("button", { name: "Close" }));
  expect(screen.queryByText(/Touch ID unlock is turned off/)).toBeNull();
});

test("export_asks_the_core_for_a_place_with_the_purpose_export", async () => {
  withTabs(0);
  vi.mocked(api.vaultPickNew).mockResolvedValueOnce("D:/x/backup.rmvault");
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  await userEvent.click(screen.getByRole("menuitem", { name: "File" }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Export backup copy…" }));
  expect(api.vaultPickNew).toHaveBeenCalledWith("export", "main-backup.rmvault");
  await waitFor(() => expect(api.vaultExport).toHaveBeenCalledWith("D:/x/backup.rmvault"));
});

test("restore_menu_entry_opens_the_dialog_and_esc_drops_the_pick", async () => {
  useVault.setState({
    status: { unlocked: true, path: "main.rmvault", name: "main", recovery: null },
    tree: { folders: [], sessions: [] },
    settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
  });
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  await userEvent.click(screen.getByRole("menuitem", { name: "File" }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Restore from backup…" }));
  expect(await screen.findByRole("dialog", { name: "Restore from backup" })).toBeInTheDocument();
  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(api.vaultRestoreCancel).toHaveBeenCalled();
});

// The tree's context menu acts on the row that was right-clicked, not on the row selected before.
function twoOfEach() {
  useVault.setState({
    status: { unlocked: true, path: "v", name: "v", recovery: null },
    tree: {
      folders: [
        { id: "f1", parentId: null, name: "Eins" },
        { id: "f2", parentId: null, name: "Zwei" },
      ],
      sessions: [
        {
          id: "s1",
          folderId: null,
          name: "Alpha",
          protocol: "ssh",
          host: "a",
          port: 22,
          username: "u",
          favorite: false,
          authKind: "password",
        },
        {
          id: "s2",
          folderId: null,
          name: "Bravo",
          protocol: "ssh",
          host: "b",
          port: 22,
          username: "u",
          favorite: false,
          authKind: "password",
        },
      ],
    },
    settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
  });
  useTabs.setState({ tabs: [], activeId: null });
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
}

test("context_menu_delete_names_the_right_clicked_session", async () => {
  twoOfEach();
  fireEvent.click(screen.getByText("Alpha"));
  fireEvent.contextMenu(screen.getByText("Bravo"));
  await userEvent.click(screen.getByRole("menuitem", { name: "Delete" }));
  expect(await screen.findByText("Delete session “Bravo”?")).toBeInTheDocument();
  expect(screen.queryByText("Delete session “Alpha”?")).not.toBeInTheDocument();
});

test("context_menu_rename_uses_the_right_clicked_folder", async () => {
  twoOfEach();
  fireEvent.click(screen.getByText(/Eins/));
  fireEvent.contextMenu(screen.getByText(/Zwei/));
  await userEvent.click(screen.getByRole("menuitem", { name: "Rename…" }));
  expect(await screen.findByDisplayValue("Zwei")).toBeInTheDocument();
  expect(screen.queryByDisplayValue("Eins")).not.toBeInTheDocument();
});

test("folder context menu exports that folder", async () => {
  twoOfEach();
  fireEvent.click(screen.getByText(/Eins/));
  fireEvent.contextMenu(screen.getByText(/Zwei/));
  await userEvent.click(screen.getByRole("menuitem", { name: "Export this folder…" }));
  expect(await screen.findByRole("dialog", { name: "Export session list" })).toBeInTheDocument();
  vi.mocked(api.vaultPickNew).mockResolvedValue("D:/x/Zwei.xml");
  await userEvent.click(screen.getByRole("button", { name: "Export…" }));
  const f = useVault.getState().tree.folders.find((x) => x.name === "Zwei")!;
  await waitFor(() => expect(api.vaultPickNew).toHaveBeenCalledWith("sessions-export", "Zwei.xml"));
  expect(api.sessionsExport).toHaveBeenCalledWith("D:/x/Zwei.xml", f.id);
});

test("folder context menu imports into that folder; the File menu imports into the whole tree", async () => {
  twoOfEach();
  vi.mocked(api.vaultPickNew).mockResolvedValue("D:/x/in.xml");
  fireEvent.contextMenu(screen.getByText(/Zwei/));
  await userEvent.click(screen.getByRole("menuitem", { name: "Import into this folder…" }));
  const f = useVault.getState().tree.folders.find((x) => x.name === "Zwei")!;
  await waitFor(() => expect(api.sessionsImportPreview).toHaveBeenLastCalledWith("D:/x/in.xml", "merge", f.id));
  expect(api.vaultPickNew).toHaveBeenCalledWith("sessions-import", "");
  await userEvent.click(screen.getByRole("button", { name: "Close" }));
  await userEvent.click(screen.getByRole("menuitem", { name: "File" }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Import session list…" }));
  await waitFor(() => expect(api.sessionsImportPreview).toHaveBeenLastCalledWith("D:/x/in.xml", "merge", null));
});

test("context_menu_delete_names_the_right_clicked_folder", async () => {
  twoOfEach();
  fireEvent.click(screen.getByText(/Eins/));
  fireEvent.contextMenu(screen.getByText(/Zwei/));
  await userEvent.click(screen.getByRole("menuitem", { name: "Delete" }));
  expect(await screen.findByText(/Zwei/, { selector: "p" })).toBeInTheDocument();
  expect(screen.queryByText(/Eins/, { selector: "p" })).not.toBeInTheDocument();
});

test("help_menu_opens_the_update_dialog_and_checks_manually", async () => {
  useVault.setState({
    status: { unlocked: true, path: "main.rmvault", name: "main", recovery: null },
    tree: { folders: [], sessions: [] },
    settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
  });
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  await userEvent.click(screen.getByRole("menuitem", { name: "Help" }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Check for updates…" }));
  expect(await screen.findByRole("dialog", { name: "Check for updates" })).toBeInTheDocument();
  expect(api.updateCheck).toHaveBeenCalledWith(true);
  expect(await screen.findByText("RAK is up to date (version 1.3.0).")).toBeInTheDocument();
});

test('"Symbol und Farbe…" saves the picked keys', async () => {
  twoOfEach();
  const save = vi.spyOn(api, "folderSave").mockResolvedValue("f2");
  fireEvent.contextMenu(screen.getByText(/Zwei/));
  await userEvent.click(screen.getByRole("menuitem", { name: "Icon and colour…" }));
  const dlg = await screen.findByRole("dialog", { name: "Icon and colour" });
  await userEvent.click(within(dlg).getByRole("button", { name: "Cloud" }));
  await userEvent.click(within(dlg).getByRole("button", { name: "Teal" }));
  expect(within(dlg).getByRole("button", { name: "Cloud" })).toHaveAttribute("aria-pressed", "true");
  await userEvent.click(within(dlg).getByRole("button", { name: "OK" }));
  await waitFor(() => expect(save).toHaveBeenCalledWith("f2", null, "Zwei", "cloud", "teal"));
  save.mockRestore();
});

test("the folder dialog offers icon and colour and keeps the stored keys when untouched", async () => {
  twoOfEach();
  useVault.setState({
    tree: {
      ...useVault.getState().tree,
      folders: [{ id: "f2", parentId: null, name: "Zwei", icon: "future-icon", color: "blue" }],
    },
  });
  const save = vi.spyOn(api, "folderSave").mockResolvedValue("f2");
  fireEvent.contextMenu(screen.getByText(/Zwei/));
  await userEvent.click(screen.getByRole("menuitem", { name: "Rename…" }));
  const dlg = await screen.findByRole("dialog");
  expect(within(dlg).getByRole("button", { name: "Blue" })).toHaveAttribute("aria-pressed", "true");
  await userEvent.click(within(dlg).getByRole("button", { name: "OK" }));
  await waitFor(() => expect(save).toHaveBeenCalledWith("f2", null, "Zwei", "future-icon", "blue"));
  save.mockRestore();
});

// ---- sidebar toggle button ----

function sidebarSetup(settings: Partial<import("../types").Settings> = {}) {
  const saveSettings = vi.fn(async () => {});
  useTabs.setState({ tabs: [], activeId: null });
  useVault.setState({
    status: { unlocked: true, path: "main.rmvault", name: "main", recovery: null },
    tree: { folders: [], sessions: [] },
    settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true, ...settings },
    saveSettings,
  });
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  return saveSettings;
}

const toggleButton = () => screen.getByRole("button", { name: /Show or hide sidebar/ });

test("sidebar button stays at the same screen position when hidden and shown", async () => {
  sidebarSetup();
  const btn = toggleButton();
  expect(btn).toHaveAttribute("title", "Show or hide sidebar (Ctrl+Shift+B)");
  expect(btn.closest(".sidebar-wrap")).toBeNull();
  expect(document.querySelector(".sidebar")).not.toBeNull();
  await userEvent.click(btn);
  expect(document.querySelector(".sidebar")).toBeNull();
  expect(toggleButton()).toBe(btn); // same element, same place in the layout
  expect(btn.parentElement?.firstElementChild).toBe(btn);
  await userEvent.click(btn);
  expect(document.querySelector(".sidebar")).not.toBeNull();
  expect(toggleButton()).toBe(btn);
});

test("Ctrl+Shift+B toggles the sidebar and Ctrl+B does not", () => {
  sidebarSetup();
  fireEvent.keyDown(window, { key: "b", ctrlKey: true });
  expect(document.querySelector(".sidebar")).not.toBeNull();
  fireEvent.keyDown(window, { key: "B", ctrlKey: true, shiftKey: true });
  expect(document.querySelector(".sidebar")).toBeNull();
  fireEvent.keyDown(window, { key: "B", ctrlKey: true, shiftKey: true });
  expect(document.querySelector(".sidebar")).not.toBeNull();
});

test("sidebar state is saved and restored from settings", async () => {
  const save = sidebarSetup();
  await userEvent.click(toggleButton());
  expect(save).toHaveBeenCalledWith(expect.objectContaining({ sidebarVisible: false }));
  cleanup();
  sidebarSetup({ sidebarVisible: false });
  expect(document.querySelector(".sidebar")).toBeNull();
});

// ---- Collapsed folders are remembered per vault ----

function withFolder(path: string) {
  useVault.setState({
    status: { unlocked: true, path, name: "main", recovery: null },
    tree: { folders: [{ id: "f1", parentId: null, name: "Prod" }], sessions: [] },
    settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
  });
}
const collapseProd = () => fireEvent.click(screen.getByText("Prod").closest("[role=treeitem]")!.querySelector(".twisty")!);

describe("collapsed folders", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.mocked(api.treeSetCollapsed).mockClear();
    vi.mocked(api.treeCollapsed).mockClear();
  });
  afterEach(() => vi.useRealTimers());

  test("collapsing writes once, 300 ms after the last change", async () => {
    withFolder("a.rmvault");
    render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
    await act(async () => {});
    expect(api.treeCollapsed).toHaveBeenCalledTimes(1);
    collapseProd();
    await act(async () => void vi.advanceTimersByTime(299));
    expect(api.treeSetCollapsed).not.toHaveBeenCalled();
    await act(async () => void vi.advanceTimersByTime(1));
    expect(api.treeSetCollapsed).toHaveBeenCalledTimes(1);
    expect(api.treeSetCollapsed).toHaveBeenCalledWith(["f1"]);
  });

  test("the saved list is shown when the vault opens", async () => {
    vi.mocked(api.treeCollapsed).mockResolvedValueOnce(["f1"]);
    withFolder("a.rmvault");
    render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
    await act(async () => {});
    expect(screen.getByText("Prod").closest("[role=treeitem]")).toHaveAttribute("aria-expanded", "false");
  });

  test("switching the vault drops the pending save", async () => {
    withFolder("a.rmvault");
    render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
    await act(async () => {});
    collapseProd();
    await act(async () => void vi.advanceTimersByTime(100));
    act(() => useVault.setState({ status: { unlocked: true, path: "b.rmvault", name: "other", recovery: null } }));
    await act(async () => void vi.advanceTimersByTime(1000));
    expect(api.treeSetCollapsed).not.toHaveBeenCalled();
    expect(api.treeCollapsed).toHaveBeenCalledTimes(2);
  });

  test("locking drops the pending save", async () => {
    withFolder("a.rmvault");
    const { rerender } = render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
    await act(async () => {});
    collapseProd();
    rerender(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} locked />);
    await act(async () => void vi.advanceTimersByTime(1000));
    expect(api.treeSetCollapsed).not.toHaveBeenCalled();
  });
});

test("session context menu opens the history of that session only", async () => {
  twoOfEach();
  vi.mocked(api.auditList).mockResolvedValue([]);
  fireEvent.contextMenu(screen.getByText("Bravo"));
  await userEvent.click(screen.getByRole("menuitem", { name: "History…" }));
  expect(await screen.findByRole("dialog", { name: "History: Bravo" })).toBeInTheDocument();
  await waitFor(() => expect(api.auditList).toHaveBeenLastCalledWith({ record: "s2" }));
});

describe("native Mac menu bridge", () => {
  const MAC_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15";
  const unlock = () =>
    useVault.setState({
      status: { unlocked: true, path: "main.rmvault", name: "main", recovery: null },
      tree: { folders: [], sessions: [] },
      settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
    });
  const models = () => vi.mocked(api.appMenuSet).mock.calls.map((c) => c[0] as AppMenuModel);
  const lastModel = () => models().at(-1)!;
  const appIds = (m: AppMenuModel) => m.app.map((e) => (e.kind === "item" ? e.id : ""));
  const allItems = (m: AppMenuModel) => [...m.app, ...m.menus.flatMap((x) => x.entries)].flatMap((e) => (e.kind === "item" ? [e] : []));
  const mainProps = { onNewVault: () => {}, onOpenVault: () => {} };

  beforeEach(() => {
    __resetAppMenuForTests();
    vi.mocked(api.appMenuSet).mockClear();
    vi.stubGlobal("requestAnimationFrame", (cb: FrameRequestCallback) => {
      cb(0);
      return 0;
    });
  });
  afterEach(async () => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    await i18n.changeLanguage("en");
  });

  /** Click a native item the way the core's `app-menu` event does (through the real listener). */
  async function nativeClick(id: string) {
    const un = await listenAppMenu();
    const cb = vi.mocked(listen).mock.calls.at(-1)![1] as (e: { payload: { id: string } }) => void;
    act(() => cb({ payload: { id } }));
    un();
  }

  test("on_the_mac_there_is_no_menubar_and_the_model_goes_to_the_core", async () => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue(MAC_UA);
    unlock();
    render(<MainWindow {...mainProps} />);
    expect(screen.queryByRole("menubar")).not.toBeInTheDocument();
    await waitFor(() => expect(api.appMenuSet).toHaveBeenCalled());
    expect(appIds(lastModel())).toEqual(["app.about", "app.updates", "tools.settings"]);
    expect(lastModel().menus[0].title).toBe("File");
  });

  test("view_item_is_a_check_item_without_prefix_on_the_mac", async () => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue(MAC_UA);
    unlock();
    render(<MainWindow {...mainProps} />);
    await waitFor(() => expect(api.appMenuSet).toHaveBeenCalled());
    const view = lastModel().menus.find((m) => m.title === "View")!;
    expect(view.entries[0]).toMatchObject({ kind: "item", id: "view.sidebar", checked: true, label: "Show sidebar" });
  });

  test("an_open_dialog_disables_every_item_in_the_next_model", async () => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue(MAC_UA);
    unlock();
    render(<MainWindow {...mainProps} />);
    await waitFor(() => expect(api.appMenuSet).toHaveBeenCalled());
    expect(allItems(lastModel()).some((e) => e.enabled)).toBe(true);
    await nativeClick("tools.settings");
    expect(await screen.findByRole("dialog", { name: "Settings" })).toBeInTheDocument();
    await waitFor(() => expect(allItems(lastModel()).every((e) => !e.enabled)).toBe(true));
  });

  test("an_app_level_save_problem_dialog_disables_every_item", async () => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue(MAC_UA);
    unlock();
    render(<MainWindow {...mainProps} />);
    await waitFor(() => expect(api.appMenuSet).toHaveBeenCalled());
    expect(allItems(lastModel()).some((e) => e.enabled)).toBe(true);
    act(() => useVault.setState({ saveProblem: "merge" }));
    await waitFor(() => expect(allItems(lastModel()).every((e) => !e.enabled)).toBe(true));
    act(() => useVault.setState({ saveProblem: null }));
    await waitFor(() => expect(allItems(lastModel()).some((e) => e.enabled)).toBe(true));
  });

  test("a_language_change_sends_a_new_model", async () => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue(MAC_UA);
    unlock();
    render(<MainWindow {...mainProps} />);
    await waitFor(() => expect(api.appMenuSet).toHaveBeenCalled());
    await act(async () => {
      await i18n.changeLanguage("de");
    });
    await waitFor(() => expect(lastModel().menus[0].title).toBe("Datei"));
  });

  test("no_model_is_published_while_locked", async () => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue(MAC_UA);
    unlock();
    render(<MainWindow {...mainProps} locked />);
    await new Promise((r) => setTimeout(r, 10));
    expect(api.appMenuSet).not.toHaveBeenCalled();
  });

  test("the_mac_toolbar_shows_while_unlocked_and_hides_in_fullscreen", async () => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue(MAC_UA);
    unlock();
    render(<MainWindow {...mainProps} />);
    expect(screen.getByRole("button", { name: "Connect" })).toBeDisabled();
    expect(document.querySelector(".mac-toolbar")).toBeInTheDocument();
    winState.fullscreen = true;
    window.dispatchEvent(new Event("resize"));
    await waitFor(() => expect(document.querySelector(".mac-toolbar")).not.toBeInTheDocument());
    winState.fullscreen = false;
    window.dispatchEvent(new Event("resize"));
    await waitFor(() => expect(document.querySelector(".mac-toolbar")).toBeInTheDocument());
  });

  test("the_mac_toolbar_shows_the_test_build_marker_from_build_info", async () => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue(MAC_UA);
    vi.mocked(api.buildInfo).mockResolvedValueOnce({ testBuild: true });
    unlock();
    render(<MainWindow {...mainProps} />);
    expect(await screen.findByText("TEST-BUILD")).toBeInTheDocument();
  });

  test("the_mac_toolbar_has_no_test_build_marker_in_a_release_build", async () => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue(MAC_UA);
    unlock();
    render(<MainWindow {...mainProps} />);
    await waitFor(() => expect(api.buildInfo).toHaveBeenCalled());
    expect(screen.queryByText("TEST-BUILD")).not.toBeInTheDocument();
  });

  test("the_lock_holder_notice_sits_below_the_mac_toolbar", () => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue(MAC_UA);
    unlock();
    const { container } = render(
      <MainWindow {...mainProps} lockHolder={{ host: "OFFICE-PC", pid: 4242, state: "open", at: null }} onDismissLockHolder={() => {}} />,
    );
    const win = container.querySelector(".main-window")!;
    expect(win.children[0]).toHaveClass("mac-toolbar");
    expect(win.children[1]).toHaveTextContent("OFFICE-PC");
  });

  test("on_windows_the_lock_holder_notice_follows_the_menubar_and_dismisses", async () => {
    unlock();
    const onDismiss = vi.fn();
    const { container } = render(
      <MainWindow
        {...mainProps}
        lockHolder={{ host: "OFFICE-PC", pid: 4242, state: "open", at: null }}
        onDismissLockHolder={onDismiss}
      />,
    );
    const win = container.querySelector(".main-window")!;
    expect(win.children[0]).toHaveAttribute("role", "menubar");
    expect(win.children[1]).toHaveTextContent("OFFICE-PC");
    await userEvent.click(within(win.children[1] as HTMLElement).getByRole("button", { name: "Close" }));
    expect(onDismiss).toHaveBeenCalled();
  });

  test("on_windows_there_is_no_mac_toolbar", () => {
    unlock();
    render(<MainWindow {...mainProps} />);
    expect(document.querySelector(".mac-toolbar")).not.toBeInTheDocument();
  });

  test("on_windows_the_menubar_stays_and_no_model_is_sent", async () => {
    unlock();
    render(<MainWindow {...mainProps} />);
    expect(screen.getByRole("menubar")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("menuitem", { name: "View" }));
    expect(screen.getByRole("menuitem", { name: "✓ Show sidebar" })).toBeInTheDocument();
    expect(api.appMenuSet).not.toHaveBeenCalled();
  });
});

describe("ping", () => {
  const base = { folderId: null, username: null, favorite: false, authKind: "password" as const };
  function pingTree() {
    useVault.setState({
      status: { unlocked: true, path: "v", name: "v", recovery: null },
      tree: {
        folders: [],
        sessions: [
          { ...base, id: "s1", name: "web01", protocol: "ssh", host: "web01", port: 22, openInWindow: true },
          { ...base, id: "s2", name: "console", protocol: "serial", host: "", port: 0 },
          { ...base, id: "s3", name: "nas-vnc", protocol: "vnc", host: "nas", port: 5900, vncTunnel: true },
          { ...base, id: "s4", name: "pi-vnc", protocol: "vnc", host: "pi", port: 5900 },
        ],
      },
      settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
    });
    useTabs.setState({ tabs: [], activeId: null });
    render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  }
  const labels = () => screen.getAllByRole("menuitem").map((m) => m.textContent);

  beforeEach(() => vi.mocked(api.openTabWindow).mockClear());

  test("ssh session menu has Ping directly before Edit, after the file view", () => {
    pingTree();
    fireEvent.contextMenu(screen.getByText("web01"));
    const l = labels();
    const ping = l.indexOf("Ping");
    expect(ping).toBeGreaterThan(-1);
    expect(l[ping - 1]).toBe("Open file transfer (SFTP)");
    expect(l[ping + 1]).toBe("Edit…");
  });

  test("no Ping for serial sessions and VNC through a tunnel; plain VNC has it", () => {
    pingTree();
    fireEvent.contextMenu(screen.getByText("console"));
    expect(screen.queryByRole("menuitem", { name: "Ping" })).not.toBeInTheDocument();
    cleanup();
    pingTree();
    fireEvent.contextMenu(screen.getByText("nas-vnc"));
    expect(screen.queryByRole("menuitem", { name: "Ping" })).not.toBeInTheDocument();
    cleanup();
    pingTree();
    fireEvent.contextMenu(screen.getByText("pi-vnc"));
    expect(screen.getByRole("menuitem", { name: "Ping" })).toBeInTheDocument();
  });

  test("Ping opens a ping tab here, also for a session set to its own window", async () => {
    pingTree();
    fireEvent.contextMenu(screen.getByText("web01"));
    await userEvent.click(screen.getByRole("menuitem", { name: "Ping" }));
    expect(api.openTabWindow).not.toHaveBeenCalled();
    const tabs = useTabs.getState().tabs;
    expect(tabs).toHaveLength(1);
    expect(tabs[0]).toMatchObject({ kind: "ping", sessionId: "s1", protocol: "ssh", title: "Ping: web01", state: "connecting" });
    expect(useTabs.getState().activeId).toBe(tabs[0].id);
  });

  test("Ping a second time for the same session activates the existing tab", async () => {
    pingTree();
    fireEvent.contextMenu(screen.getByText("web01"));
    await userEvent.click(screen.getByRole("menuitem", { name: "Ping" }));
    const pingId = useTabs.getState().tabs[0].id;
    fireEvent.contextMenu(screen.getByText("pi-vnc"));
    await userEvent.click(screen.getByRole("menuitem", { name: "Connect" }));
    expect(useTabs.getState().activeId).not.toBe(pingId);
    fireEvent.contextMenu(screen.getByRole("treeitem", { name: /web01/ }));
    await userEvent.click(screen.getByRole("menuitem", { name: "Ping" }));
    expect(useTabs.getState().tabs).toHaveLength(2);
    expect(useTabs.getState().activeId).toBe(pingId);
  });

  test("a ping tab renders the ping dashboard, not the protocol renderer", () => {
    pingTree();
    act(() =>
      useTabs.setState({
        tabs: [{ id: "p1", kind: "ping", sessionId: "s1", protocol: "ssh", title: "Ping: web01", state: "connecting" }],
        activeId: "p1",
      }),
    );
    expect(screen.getByRole("button", { name: "Pause" })).toBeInTheDocument();
    expect(document.querySelector(".ping-tab")).not.toBeNull();
  });

  test("moving a ping tab to its own window passes its kind", async () => {
    pingTree();
    act(() =>
      useTabs.setState({
        tabs: [{ id: "p1", kind: "ping", sessionId: "s1", protocol: "ssh", title: "Ping: web01", state: "connecting" }],
        activeId: "p1",
      }),
    );
    fireEvent.contextMenu(screen.getByRole("tab", { name: /Ping: web01/ }));
    await userEvent.click(screen.getByRole("menuitem", { name: "Open in new window" }));
    expect(api.openTabWindow).toHaveBeenCalledWith({
      protocol: "ssh",
      title: "Ping: web01",
      sessionId: "s1",
      target: null,
      kind: "ping",
    });
  });
});

test("a server's login question never takes the keyboard from the change-password dialog", async () => {
  useTabs.setState({
    tabs: [{ id: "t1", kind: "ping", sessionId: null, protocol: "ssh", title: "u@web01", state: "connecting" }],
    activeId: "t1",
  });
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  await userEvent.click(screen.getByRole("menuitem", { name: "File" }));
  await userEvent.click(screen.getByRole("menuitem", { name: /master password/i }));
  await userEvent.keyboard("ma");
  act(() =>
    useSshPrompts.getState().push("t1", {
      type: "credentials",
      promptId: 7,
      kind: "interactive",
      prompts: [{ text: "Code:", echo: false }],
      attempt: 1,
      canSave: false,
    }),
  );
  await userEvent.keyboard("ster");
  expect(screen.getByLabelText("Current master password")).toHaveValue("master");
  await userEvent.keyboard("{Escape}");
  expect(screen.getByLabelText("Code:")).toHaveFocus();
  act(() => useSshPrompts.getState().clearTab("t1"));
});

test("the Enter that starts a VNC quick connect does not answer its own question", async () => {
  withTabs(0);
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  const search = screen.getByRole("searchbox");
  await userEvent.type(search, "vnc server:5901{Enter>3/}");
  expect(await screen.findByRole("dialog")).toHaveTextContent("server:5901");
  expect(screen.getByRole("button", { name: "Cancel" })).toHaveFocus();
  expect(api.vncConnect).not.toHaveBeenCalled();
  await userEvent.click(screen.getByRole("button", { name: "Connect anyway" }));
  expect(api.vncConnect).toHaveBeenCalledTimes(1);
});

test("a quick connect to an IPv6 address shows it in brackets from the start", async () => {
  withTabs(0);
  render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
  await userEvent.type(screen.getByRole("searchbox"), "vnc [[2001:db8::1]:5901{Enter}");
  expect(useTabs.getState().tabs.map((tab) => tab.info?.target)).toEqual(["[2001:db8::1]:5901"]);
});
