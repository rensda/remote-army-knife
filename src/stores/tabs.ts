import { create } from "zustand";
import type { Protocol } from "../types";

export type TabState = "connecting" | "connected" | "disconnected" | "placeholder";

export interface Tab {
  id: string;
  /** `null` for quick-connect tabs without a stored session. */
  sessionId: string | null;
  protocol: Protocol;
  title: string;
  state: TabState;
  /** `"ping"`: a ping dashboard instead of a protocol renderer. */
  kind?: "ping";
  /** Quick-connect target, when `sessionId` is null. */
  target?: { host: string; port: number; user?: string };
  /** Shown in the status bar / disconnect overlay. */
  info?: {
    legacy?: boolean;
    message?: string;
    /** Where the tab connects, as the core told it last (`connecting`); until then as the tree has it. */
    target?: string;
    mode?: "sftp" | "scp";
    /** RDP: how the certificate was accepted, desktop size, only scaled. */
    cert?: "ca" | "pinned";
    size?: string;
    scaled?: boolean;
    /** Hyper-V: the VM on that host, as the core told it. */
    vm?: string;
    /** VNC: name of the SSH tunnel session, view-only mode. */
    tunnel?: string;
    /** VNC: where that session logs in, as the core told it. */
    tunnelTarget?: string;
    viewOnly?: boolean;
    /** SSH/Telnet: file name of a running recording. */
    recording?: string | null;
    /** SSH/Telnet: current (zoomed) font size. */
    fontSize?: number;
    /** Ping: last round-trip time in ms, `null` without a reply. */
    pingMs?: number | null;
  };
}

interface TabsStore {
  tabs: Tab[];
  activeId: string | null;
  open: (tab: Tab) => void;
  close: (id: string) => void;
  activate: (id: string) => void;
  move: (from: number, to: number) => void;
  update: (id: string, patch: Partial<Pick<Tab, "state" | "info">>) => void;
}

export const useTabs = create<TabsStore>((set) => ({
  tabs: [],
  activeId: null,
  open: (tab) => set((s) => ({ tabs: [...s.tabs, tab], activeId: tab.id })),
  close: (id) =>
    set((s) => {
      const i = s.tabs.findIndex((t) => t.id === id);
      if (i < 0) return s;
      const tabs = s.tabs.filter((t) => t.id !== id);
      let activeId = s.activeId;
      if (s.activeId === id) activeId = (tabs[i] ?? tabs[i - 1])?.id ?? null;
      return { tabs, activeId };
    }),
  activate: (id) => set({ activeId: id }),
  update: (id, patch) =>
    set((s) => ({
      tabs: s.tabs.map((t) => (t.id === id ? { ...t, ...patch, info: { ...t.info, ...patch.info } } : t)),
    })),
  move: (from, to) =>
    set((s) => {
      const n = s.tabs.length;
      if (from < 0 || to < 0 || from >= n || to >= n || from === to) return s;
      const tabs = [...s.tabs];
      const [t] = tabs.splice(from, 1);
      tabs.splice(to, 0, t);
      return { tabs };
    }),
}));
