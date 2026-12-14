import { StrictMode } from "react";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { vi } from "vitest";
import DetachedWindow from "./DetachedWindow";
import { api } from "../api";
import { useTabs } from "../stores/tabs";
import { useVault } from "../stores/vault";

const close = vi.hoisted(() => vi.fn(async () => {}));
const listeners = vi.hoisted(() => new Map<string, (e?: { payload: unknown }) => unknown>());

vi.mock("@tauri-apps/api/window", () => ({
  getCurrentWindow: () => ({ close, setFullscreen: vi.fn(), isFullscreen: async () => false, setTitle: vi.fn() }),
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: (e?: { payload: unknown }) => unknown) => {
    listeners.set(name, cb);
    return () => listeners.delete(name);
  }),
  emit: vi.fn(async () => {}),
}));
vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async () => null),
  Channel: class {
    onmessage: (m: unknown) => void = () => {};
  },
}));
vi.stubGlobal(
  "ResizeObserver",
  class {
    observe() {}
    disconnect() {}
  },
);
vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      windowTabSpec: vi.fn(async () => ({
        protocol: "rdp",
        title: "dc01",
        sessionId: null,
        target: { host: "dc01", port: 3389 },
      })),
      vaultStatus: vi.fn(async () => ({ unlocked: true, path: "v", name: "v", recovery: null })),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
      autolockRemaining: vi.fn(async () => null),
      rdpConnect: vi.fn(async () => {}),
      rdpClose: vi.fn(async () => {}),
      activityPing: vi.fn(async () => {}),
      vaultTeamUpgrade: vi.fn(async () => {}),
    },
  };
});

beforeEach(() => {
  vi.clearAllMocks();
  useTabs.setState({ tabs: [], activeId: null });
  useVault.setState({ saveProblem: null, problemWho: null, lastRefresh: null, restored: null });
});

test("shows_the_tab_it_was_opened_for_and_connects", async () => {
  render(<DetachedWindow />);
  expect(await screen.findByRole("tab", { name: /dc01/ })).toBeInTheDocument();
  await waitFor(() => expect(api.rdpConnect).toHaveBeenCalled());
});

test("a_locked_vault_covers_the_window", async () => {
  render(<DetachedWindow />);
  await screen.findByRole("tab", { name: /dc01/ });
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: false, path: null, name: null, recovery: null });
  await act(async () => listeners.get("vault-locked")?.());
  expect(await screen.findByText(/Unlock it in the main window/)).toBeInTheDocument();
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: true, path: "v", name: "v", recovery: null });
  await act(async () => listeners.get("vault-unlocked")?.());
  await waitFor(() => expect(screen.queryByText(/Unlock it in the main window/)).not.toBeInTheDocument());
});

test("closing_the_last_tab_closes_the_window", async () => {
  render(<DetachedWindow />);
  const tab = await screen.findByRole("tab", { name: /dc01/ });
  fireEvent.mouseDown(tab, { button: 1 });
  await waitFor(() => expect(close).toHaveBeenCalled());
});

test("strict_mode_double_start_opens_the_tab_once", async () => {
  render(
    <StrictMode>
      <DetachedWindow />
    </StrictMode>,
  );
  await screen.findByRole("tab", { name: /dc01/ });
  await new Promise((r) => setTimeout(r, 20));
  expect(screen.getAllByRole("tab")).toHaveLength(1);
  expect(screen.queryByRole("button", { name: "New connection" })).not.toBeInTheDocument();
});

test("detached_window_refreshes_on_vault_refreshed", async () => {
  render(<DetachedWindow />);
  await screen.findByRole("tab", { name: /dc01/ });
  await waitFor(() => expect(api.tree).toHaveBeenCalled());
  vi.mocked(api.tree).mockClear();
  await act(async () => {
    await listeners.get("vault-refreshed")?.({ payload: { by: "b@pc2", at: Date.now() } });
  });
  expect(api.tree).toHaveBeenCalledTimes(1);
  expect(await screen.findByText(/Vault refreshed \(by b@pc2/)).toBeInTheDocument();
});

test("detached_window_shows_the_save_problem_dialogs", async () => {
  render(<DetachedWindow />);
  await screen.findByRole("tab", { name: /dc01/ });
  await act(async () => {
    await listeners.get("vault-save-problem")?.({ payload: { code: "vault.upgrade_question", who: null } });
  });
  expect(await screen.findByText(/converted for team use/)).toBeInTheDocument();
});

test("answer_in_one_window_closes_the_dialog_in_the_others", async () => {
  render(<DetachedWindow />);
  await screen.findByRole("tab", { name: /dc01/ });
  await act(async () => {
    await listeners.get("vault-save-problem")?.({ payload: { code: "vault.upgrade_question", who: null } });
  });
  expect(await screen.findByText(/converted for team use/)).toBeInTheDocument();
  // "Nein" in the main window
  await act(async () => {
    await listeners.get("vault-save-problem-cleared")?.({ payload: { origin: "main-window" } });
  });
  expect(screen.queryByText(/converted for team use/)).not.toBeInTheDocument();
  expect(api.vaultTeamUpgrade).not.toHaveBeenCalled();
});

test("detached_window_shows_the_rollback_dialog_too", async () => {
  render(<DetachedWindow />);
  await screen.findByRole("tab", { name: /dc01/ });
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: true, path: "v", name: "v", recovery: null, unsaved: true });
  await act(async () => {
    await listeners.get("vault-rolled-back")?.({ payload: { file: 4, mark: 7 } });
  });
  expect(await screen.findByText(/revision 4 instead of 7/)).toBeInTheDocument();
  // answered in the main window: closes here as well
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: true, path: "v", name: "v", recovery: null });
  await act(async () => {
    await listeners.get("vault-save-problem-cleared")?.({ payload: { origin: "main-window" } });
  });
  expect(screen.queryByText(/revision 4 instead of 7/)).not.toBeInTheDocument();
});

describe("app shortcuts in a detached window on the Mac", () => {
  beforeEach(() => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15");
  });
  afterEach(() => vi.restoreAllMocks());

  test("a_28px_drag_strip_sits_on_top_on_the_mac_only", async () => {
    render(<DetachedWindow />);
    await screen.findByRole("tab", { name: /dc01/ });
    expect(document.querySelector(".mac-drag-strip")).toHaveAttribute("data-tauri-drag-region");
  });

  test("cmd_l_and_cmd_shift_b_are_inert_but_cmd_q_still_reaches_the_menu", async () => {
    const { unmount } = render(<DetachedWindow />);
    await screen.findByRole("tab", { name: /dc01/ });
    // fireEvent returns false when the default was prevented
    expect(fireEvent.keyDown(window, { key: "l", metaKey: true })).toBe(false);
    expect(fireEvent.keyDown(window, { key: "B", metaKey: true, shiftKey: true })).toBe(false);
    expect(fireEvent.keyDown(window, { key: "q", metaKey: true })).toBe(true);
    unmount();
    // the listener is gone with the window
    expect(fireEvent.keyDown(window, { key: "l", metaKey: true })).toBe(true);
  });
});

test("windows_detached_window_leaves_ctrl_l_alone", async () => {
  render(<DetachedWindow />);
  await screen.findByRole("tab", { name: /dc01/ });
  expect(fireEvent.keyDown(window, { key: "l", ctrlKey: true })).toBe(true);
});

test("windows_detached_window_has_no_drag_strip", async () => {
  render(<DetachedWindow />);
  await screen.findByRole("tab", { name: /dc01/ });
  expect(document.querySelector(".mac-drag-strip")).toBeNull();
});

test("a_ping_spec_opens_a_ping_tab_that_pings_again_here", async () => {
  vi.mocked(api.windowTabSpec).mockResolvedValueOnce({
    protocol: "ssh",
    title: "Ping: web01",
    sessionId: "s1",
    target: null,
    kind: "ping",
  });
  render(<DetachedWindow />);
  await screen.findByRole("tab", { name: /Ping: web01/ });
  expect(useTabs.getState().tabs[0]).toMatchObject({ kind: "ping", sessionId: "s1", state: "connecting" });
  expect(screen.getByRole("button", { name: "Pause" })).toBeInTheDocument();
  expect(api.rdpConnect).not.toHaveBeenCalled();
});
