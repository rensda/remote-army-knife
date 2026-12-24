import { act, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, vi } from "vitest";
import App from "./App";
import { api } from "./api";
import { __resetAppMenuForTests, listenAppMenu } from "./lib/appMenu";
import type { AppMenuModel, TreeDto } from "./types";
import { useTabs } from "./stores/tabs";
import { useVault } from "./stores/vault";

const listeners = vi.hoisted(() => new Map<string, (e?: { payload: unknown }) => void>());
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: (e?: { payload: unknown }) => void) => {
    listeners.set(name, cb);
    return () => listeners.delete(name);
  }),
}));
vi.mock("./api", async (orig) => {
  const real = await orig<typeof import("./api")>();
  return {
    ...real,
    api: {
      ...real.api,
      vaultStatus: vi.fn(async () => ({ unlocked: false, path: null, name: null })),
      settingsGet: vi.fn(async () => ({
        language: null,
        recentVaults: ["C:\\v\\main.rmvault"],
        autolockMinutes: 15,
        copyOnSelect: true,
      })),
      autolockRemaining: vi.fn(async () => null),
      activityPing: vi.fn(async () => {}),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
      credentialsList: vi.fn(async () => []),
      credentialMergeCandidates: vi.fn(async () => []),
      appMenuSet: vi.fn(async () => {}),
    },
  };
});

test("locked with open tabs keeps the main window mounted but hidden", async () => {
  useTabs.setState({
    tabs: [{ id: "t1", sessionId: null, protocol: "vnc", title: "dc01", state: "placeholder" }],
    activeId: "t1",
  });
  render(<App />);
  expect(await screen.findByText("Unlock vault")).toBeInTheDocument();
  const main = document.querySelector(".main-window");
  expect(main).not.toBeNull();
  expect(main).toHaveAttribute("inert");
  expect(main?.closest(".locked-background")).not.toBeNull();
});

test("locked without tabs shows only the unlock screen", async () => {
  useTabs.setState({ tabs: [], activeId: null });
  useVault.setState({ settings: null });
  render(<App />);
  expect(await screen.findByText("Unlock vault")).toBeInTheDocument();
  expect(document.querySelector(".main-window")).toBeNull();
  expect(document.querySelector(".mac-drag-strip")).toBeNull();
});

test("a refresh reply that arrives after the lock does not open the main window again", async () => {
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: true, path: "v", name: "v", recovery: null });
  useTabs.setState({ tabs: [], activeId: null });
  render(<App />);
  await waitFor(() => expect(document.querySelector(".main-window:not([inert])")).not.toBeNull());

  let reply!: (tree: TreeDto) => void;
  vi.mocked(api.tree).mockReturnValueOnce(new Promise((resolve) => (reply = resolve)));
  await act(async () => void listeners.get("vault-refreshed")!({ payload: { by: "b@pc2", at: Date.now() } }));
  expect(reply).toBeDefined();
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: false, path: null, name: null, recovery: null });
  await act(async () => listeners.get("vault-locked")!());
  expect(screen.getByText("Unlock vault")).toBeInTheDocument();

  await act(async () => reply({ folders: [], sessions: [] }));
  expect(screen.getByText("Unlock vault")).toBeInTheDocument();
  expect(document.querySelector(".main-window")).toBeNull();
});

describe("native Mac menu", () => {
  beforeEach(() => {
    __resetAppMenuForTests();
    vi.mocked(api.appMenuSet).mockClear();
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15");
    vi.stubGlobal("requestAnimationFrame", (cb: FrameRequestCallback) => {
      cb(0);
      return 0;
    });
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  const click = (id: string) => act(() => listeners.get("app-menu")!({ payload: { id } }));
  const lastModel = () => vi.mocked(api.appMenuSet).mock.calls.at(-1)![0] as AppMenuModel;
  const idsOf = (m: AppMenuModel) => [...m.app, ...m.menus.flatMap((x) => x.entries)].flatMap((e) => (e.kind === "item" ? [e.id] : []));

  async function lockedWelcome() {
    // Locked, no vault yet, no tabs: only the Welcome screen is mounted (no MainWindow).
    vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: false, path: null, name: null, recovery: null });
    vi.mocked(api.settingsGet).mockResolvedValueOnce({ language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true });
    useTabs.setState({ tabs: [], activeId: null });
    useVault.setState({ settings: null });
    render(<App />);
    await waitFor(() => expect(api.appMenuSet).toHaveBeenCalled());
    const un = await listenAppMenu();
    return un;
  }

  test("every_locked_screen_has_a_drag_strip", async () => {
    await lockedWelcome();
    expect(document.querySelector(".mac-drag-strip")).toHaveAttribute("data-tauri-drag-region");
  });

  test("locked_model_has_about_updates_and_the_start_screen_vault_items", async () => {
    const un = await lockedWelcome();
    expect(document.querySelector(".main-window")).toBeNull();
    expect(idsOf(lastModel())).toEqual(["app.about", "app.updates", "file.new_vault", "file.open_vault"]);
    un();
  });

  test("native_about_menu_opens_the_about_dialog_on_the_welcome_screen", async () => {
    const un = await lockedWelcome();
    click("app.about");
    expect(await screen.findByRole("dialog", { name: /About/ })).toBeInTheDocument();
    un();
  });

  test("native_updates_menu_opens_the_update_dialog_while_locked", async () => {
    const un = await lockedWelcome();
    click("app.updates");
    expect(await screen.findByRole("dialog", { name: /update/i })).toBeInTheDocument();
    un();
  });

  test("an_open_dialog_disables_the_locked_model_until_it_closes", async () => {
    const un = await lockedWelcome();
    const allOff = () =>
      [...lastModel().app, ...lastModel().menus.flatMap((m) => m.entries)].every((e) => e.kind !== "item" || !e.enabled);
    click("app.about");
    await screen.findByRole("dialog", { name: /About/ });
    await waitFor(() => expect(allOff()).toBe(true));
    act(() => screen.getByRole("button", { name: /close|ok/i }).click());
    await waitFor(() => expect(allOff()).toBe(false));
    click("app.updates");
    await screen.findByRole("dialog", { name: /update/i });
    await waitFor(() => expect(allOff()).toBe(true));
    un();
  });

  test("a_dialog_of_the_unlock_screen_disables_the_locked_model", async () => {
    // The Unlock screen has its own update dialog (not App's): the registry still sees it.
    vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: false, path: null, name: null, recovery: null });
    useTabs.setState({ tabs: [], activeId: null });
    useVault.setState({ settings: null });
    render(<App />);
    const allOff = () =>
      [...lastModel().app, ...lastModel().menus.flatMap((m) => m.entries)].every((e) => e.kind !== "item" || !e.enabled);
    await screen.findByText("Unlock vault");
    await waitFor(() => expect(api.appMenuSet).toHaveBeenCalled());
    expect(allOff()).toBe(false);
    act(() => screen.getByRole("button", { name: "Check for updates…" }).click());
    await screen.findByRole("dialog", { name: /update/i });
    await waitFor(() => expect(allOff()).toBe(true));
  });

  test("unlocked_App_leaves_the_menu_to_MainWindow", async () => {
    vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: true, path: "main.rmvault", name: "main", recovery: null });
    useTabs.setState({ tabs: [], activeId: null });
    render(<App />);
    await waitFor(() => expect(document.querySelector(".main-window:not([inert])")).not.toBeNull());
    await waitFor(() => expect(api.appMenuSet).toHaveBeenCalled());
    // MainWindow is the only sender: its model carries Settings in the app menu
    expect(lastModel().app.map((e) => (e.kind === "item" ? e.id : ""))).toEqual(["app.about", "app.updates", "tools.settings"]);
  });
});

test("windows_never_publishes_a_menu", async () => {
  vi.mocked(api.appMenuSet).mockClear();
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: false, path: null, name: null, recovery: null });
  useTabs.setState({ tabs: [], activeId: null });
  render(<App />);
  expect(await screen.findByText("Unlock vault")).toBeInTheDocument();
  expect(api.appMenuSet).not.toHaveBeenCalled();
});
