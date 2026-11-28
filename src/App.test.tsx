import { render, screen } from "@testing-library/react";
import { vi } from "vitest";
import App from "./App";
import { useTabs } from "./stores/tabs";
import { useVault } from "./stores/vault";

vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));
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
    },
  };
});

test("locked with open tabs keeps the main window mounted but hidden", async () => {
  useTabs.setState({
    tabs: [{ id: "t1", sessionId: null, protocol: "rdp", title: "dc01", state: "placeholder" }],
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
