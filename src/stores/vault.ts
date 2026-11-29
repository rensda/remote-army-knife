import { create } from "zustand";
import { listen } from "@tauri-apps/api/event";
import { api, ApiError } from "../api";
import type { Settings, TreeDto, VaultStatus } from "../types";

/** Why the last save could not reach the file; shows the save-problem dialog. */
export type SaveProblem = "conflict" | "missing" | null;

interface VaultStore {
  status: VaultStatus;
  tree: TreeDto;
  settings: Settings | null;
  saveProblem: SaveProblem;
  refresh: () => Promise<void>;
  lock: () => Promise<void>;
  loadSettings: () => Promise<Settings>;
  saveSettings: (s: Settings) => Promise<void>;
  setSaveProblem: (p: SaveProblem) => void;
  /** Run a mutating API call; flags save problems and refreshes the tree afterwards. */
  mutate: <T>(fn: () => Promise<T>) => Promise<T>;
}

/** Error codes that open the save-problem dialog instead of a plain notice. */
export function saveProblemOf(code: string): SaveProblem {
  if (code === "vault.conflict") return "conflict";
  if (code === "vault.missing") return "missing";
  return null;
}

const LOCKED: VaultStatus = { unlocked: false, path: null, name: null, recovery: null };

/** The core's status after a lock (it may report a recovery copy). */
const lockedStatus = () => api.vaultStatus().catch(() => LOCKED);
const EMPTY_TREE: TreeDto = { folders: [], sessions: [] };

export const useVault = create<VaultStore>((set, get) => ({
  status: LOCKED,
  tree: EMPTY_TREE,
  settings: null,
  saveProblem: null,
  refresh: async () => {
    const status = await api.vaultStatus();
    const tree = status.unlocked ? await api.tree() : EMPTY_TREE;
    set({ status, tree });
  },
  lock: async () => {
    await api.vaultLock();
    set({ status: await lockedStatus(), tree: EMPTY_TREE, saveProblem: null });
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
  setSaveProblem: (saveProblem) => set({ saveProblem }),
  mutate: async (fn) => {
    try {
      return await fn();
    } catch (e) {
      const problem = e instanceof ApiError ? saveProblemOf(e.code) : null;
      if (problem) set({ saveProblem: problem });
      throw e;
    } finally {
      await get().refresh().catch(() => {});
    }
  },
}));

/** React to the core locking the vault on its own (idle, Win+L, suspend). */
export function listenForAutoLock(): Promise<() => void> {
  return listen("vault-locked", async () => {
    useVault.setState({ status: LOCKED, tree: EMPTY_TREE, saveProblem: null });
    const status = await lockedStatus();
    if (!useVault.getState().status.unlocked) useVault.setState({ status });
  });
}
