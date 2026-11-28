import { create } from "zustand";
import { listen } from "@tauri-apps/api/event";
import { api, ApiError } from "../api";
import type { Settings, TreeDto, VaultStatus } from "../types";

interface VaultStore {
  status: VaultStatus;
  tree: TreeDto;
  settings: Settings | null;
  /** Set when a save hit a conflict; shows the conflict dialog. */
  conflict: boolean;
  refresh: () => Promise<void>;
  lock: () => Promise<void>;
  loadSettings: () => Promise<Settings>;
  saveSettings: (s: Settings) => Promise<void>;
  setConflict: (c: boolean) => void;
  /** Run a mutating API call; flags conflicts and refreshes the tree afterwards. */
  mutate: <T>(fn: () => Promise<T>) => Promise<T>;
}

const LOCKED: VaultStatus = { unlocked: false, path: null, name: null };
const EMPTY_TREE: TreeDto = { folders: [], sessions: [] };

export const useVault = create<VaultStore>((set, get) => ({
  status: LOCKED,
  tree: EMPTY_TREE,
  settings: null,
  conflict: false,
  refresh: async () => {
    const status = await api.vaultStatus();
    const tree = status.unlocked ? await api.tree() : EMPTY_TREE;
    set({ status, tree });
  },
  lock: async () => {
    await api.vaultLock();
    set({ status: LOCKED, tree: EMPTY_TREE, conflict: false });
  },
  loadSettings: async () => {
    const settings = await api.settingsGet();
    set({ settings });
    return settings;
  },
  saveSettings: async (settings) => {
    await api.settingsSet(settings);
    set({ settings });
  },
  setConflict: (conflict) => set({ conflict }),
  mutate: async (fn) => {
    try {
      return await fn();
    } catch (e) {
      if (e instanceof ApiError && e.code === "vault.conflict") set({ conflict: true });
      throw e;
    } finally {
      await get().refresh().catch(() => {});
    }
  },
}));

/** React to the core locking the vault on its own (idle, Win+L, suspend). */
export function listenForAutoLock(): Promise<() => void> {
  return listen("vault-locked", () => {
    useVault.setState({ status: LOCKED, tree: EMPTY_TREE, conflict: false });
  });
}
