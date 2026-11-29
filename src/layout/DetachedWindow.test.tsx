import { StrictMode } from "react";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { vi } from "vitest";
import DetachedWindow from "./DetachedWindow";
import { api } from "../api";
import { useTabs } from "../stores/tabs";

const close = vi.hoisted(() => vi.fn(async () => {}));
const listeners = vi.hoisted(() => new Map<string, () => void>());

vi.mock("@tauri-apps/api/window", () => ({
  getCurrentWindow: () => ({ close, setFullscreen: vi.fn(), isFullscreen: async () => false, setTitle: vi.fn() }),
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: () => void) => {
    listeners.set(name, cb);
    return () => listeners.delete(name);
  }),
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
    },
  };
});

beforeEach(() => {
  vi.clearAllMocks();
  useTabs.setState({ tabs: [], activeId: null });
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
