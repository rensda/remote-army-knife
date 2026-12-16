import { act, cleanup, render, waitFor } from "@testing-library/react";
import { useState, type FC } from "react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import MainWindow from "./MainWindow";
import Modal from "../components/Modal";
import { api } from "../api";
import { __resetAppMenuForTests } from "../lib/appMenu";
import { useOpenModals } from "../stores/openModals";
import { useTabs, type Tab } from "../stores/tabs";
import { useVault } from "../stores/vault";
import type { AppMenuModel } from "../types";

vi.mock("@tauri-apps/api/window", () => ({
  getCurrentWindow: () => ({ close: vi.fn(), isFullscreen: async () => false, title: async () => "RAK" }),
}));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));
vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      appMenuSet: vi.fn(async () => {}),
      treeCollapsed: vi.fn(async () => [] as string[]),
      autolockRemaining: vi.fn(async () => null),
      updateCheck: vi.fn(async () => ({ status: "upToDate", current: "1", version: null, released: null, notes: null, action: null })),
    },
  };
});
// A stand-in tab whose "dialog" is a shared Modal, like TerminalTab's / FileTab's.
vi.mock("../tabs/registry", () => {
  const Stub: FC<{ tab: Tab }> = ({ tab }) => {
    const [open, setOpen] = useState(false);
    return (
      <div>
        <button data-testid={`open-${tab.id}`} onClick={() => setOpen(true)} />
        <button data-testid={`close-${tab.id}`} onClick={() => setOpen(false)} />
        {open && <Modal title={`Dialog ${tab.id}`}>x</Modal>}
      </div>
    );
  };
  return { tabRenderers: { ssh: Stub, sftp: Stub, telnet: Stub, rdp: Stub, vnc: Stub, serial: Stub, hyperv: Stub } };
});
vi.stubGlobal(
  "ResizeObserver",
  class {
    observe() {}
    disconnect() {}
  },
);

const MAC_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15";
const models = () => vi.mocked(api.appMenuSet).mock.calls.map((c) => c[0] as AppMenuModel);
const last = () => models().at(-1)!;
const items = (m: AppMenuModel) => [...m.app, ...m.menus.flatMap((x) => x.entries)].flatMap((e) => (e.kind === "item" ? [e] : []));
const byTestId = (id: string) => document.querySelector(`[data-testid="${id}"]`) as HTMLElement;

describe("modals inside tabs disable the native menu", () => {
  beforeEach(() => {
    __resetAppMenuForTests();
    vi.mocked(api.appMenuSet).mockClear();
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue(MAC_UA);
    vi.stubGlobal("requestAnimationFrame", (cb: FrameRequestCallback) => {
      cb(0);
      return 0;
    });
    useVault.setState({
      status: { unlocked: true, path: "main.rmvault", name: "main", recovery: null },
      tree: { folders: [], sessions: [] },
      settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
    });
    useTabs.setState({
      tabs: ["t0", "t1"].map((id) => ({ id, sessionId: null, protocol: "ssh" as const, title: id, state: "connected" as const })),
      activeId: "t0",
    });
  });
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    useOpenModals.setState({ openModals: 0 });
  });

  test("a_dialog_in_the_active_tab_disables_every_item_until_it_closes", async () => {
    render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
    await waitFor(() => expect(api.appMenuSet).toHaveBeenCalled());
    expect(items(last()).some((e) => e.enabled)).toBe(true);
    act(() => byTestId("open-t0").click());
    await waitFor(() => expect(items(last()).every((e) => !e.enabled)).toBe(true));
    act(() => byTestId("close-t0").click());
    await waitFor(() => expect(items(last()).some((e) => e.enabled)).toBe(true));
  });

  test("a_dialog_in_an_inactive_tab_leaves_the_menu_enabled", async () => {
    render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
    await waitFor(() => expect(api.appMenuSet).toHaveBeenCalled());
    act(() => byTestId("open-t1").click());
    expect(useOpenModals.getState().openModals).toBe(0);
    expect(items(last()).some((e) => e.enabled)).toBe(true);
    // switching to that tab brings its dialog in front: now the menu goes off
    act(() => useTabs.getState().activate("t1"));
    await waitFor(() => expect(items(last()).every((e) => !e.enabled)).toBe(true));
  });
});
