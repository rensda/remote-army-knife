import { act, render, screen, waitFor } from "@testing-library/react";
import { vi } from "vitest";
import App from "./App";
import { api } from "./api";
import { useTabs } from "./stores/tabs";
import { useVault } from "./stores/vault";

const listeners = vi.hoisted(() => new Map<string, () => void>());
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: () => void) => {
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
});

test("native_about_menu_opens_the_about_dialog_on_the_welcome_screen", async () => {
  // Locked, no vault yet, no tabs: only the Welcome screen is mounted (no MainWindow).
  vi.mocked(api.settingsGet).mockResolvedValueOnce({ language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true });
  useTabs.setState({ tabs: [], activeId: null });
  useVault.setState({ settings: null });
  render(<App />);
  await waitFor(() => expect(listeners.has("menu-about")).toBe(true));
  expect(document.querySelector(".main-window")).toBeNull();
  act(() => listeners.get("menu-about")!());
  expect(await screen.findByRole("dialog", { name: /About/ })).toBeInTheDocument();
});

test("native_about_menu_opens_one_about_dialog_when_unlocked", async () => {
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: true, path: "main.rmvault", name: "main", recovery: null });
  useTabs.setState({ tabs: [], activeId: null });
  render(<App />);
  await waitFor(() => expect(document.querySelector(".main-window:not([inert])")).not.toBeNull());
  await waitFor(() => expect(listeners.has("menu-about")).toBe(true));
  act(() => listeners.get("menu-about")!());
  expect(await screen.findAllByRole("dialog", { name: /About/ })).toHaveLength(1);
});
