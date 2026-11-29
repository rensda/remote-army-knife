import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import MainWindow from "./MainWindow";
import { useVault } from "../stores/vault";

vi.mock("@tauri-apps/api/window", () => ({ getCurrentWindow: () => ({ close: vi.fn() }) }));
vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, autolockRemaining: vi.fn(async () => null) } };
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
