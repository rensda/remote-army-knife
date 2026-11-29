import { create } from "zustand";
import { listen } from "@tauri-apps/api/event";
import { api, ApiError } from "../api";
import type { Settings, TreeDto, VaultStatus } from "../types";

/**
 * Why the last save could not reach the file; shows the save-problem dialog. In every case
 * the change waits in the core's memory, so the dialog answers with `vault_save`,
 * `vault_resolve`, `vault_team_upgrade` or `vault_reopen`, never by sending the original
 * command again (that could create a second record).
 * - `conflict`, `missing`: as in 1.1 (file changed by an old version, file gone)
 * - `merge`: a colleague changed the same records (`vault_conflicts`)
 * - `upgrade`: the first save asks whether to convert the vault for team use
 * - `busy`: a colleague is writing the file right now (`problemWho`)
 * - `password`: a colleague changed the master password
 */
export type SaveProblem = "conflict" | "missing" | "merge" | "upgrade" | "busy" | "password" | null;

/** A colleague's save taken over in the background (`vault-refreshed`). */
export interface LastRefresh {
  /** `Benutzer@Rechner`, null if the file does not say. */
  by: string | null;
  /** Unix ms. */
  at: number;
}

interface VaultStore {
  status: VaultStatus;
  tree: TreeDto;
  settings: Settings | null;
  saveProblem: SaveProblem;
  /** Who the save problem names (holder of the write lock for `busy`). */
  problemWho: string | null;
  /** For the status line; a new object for every refresh. */
  lastRefresh: LastRefresh | null;
  /** Deleted records a save brought back because something still uses them. */
  restored: string[] | null;
  refresh: () => Promise<void>;
  lock: () => Promise<void>;
  loadSettings: () => Promise<Settings>;
  saveSettings: (s: Settings) => Promise<void>;
  setSaveProblem: (p: SaveProblem) => void;
  /** Run a mutating API call; flags save problems and refreshes the tree afterwards. */
  mutate: <T>(fn: () => Promise<T>) => Promise<T>;
  /**
   * Answer the save-problem dialog with `fn` (vault_save, vault_resolve, …). Saved: the
   * dialog closes. Still waiting (busy again, a new conflict, …): that problem's dialog.
   * Returns the problem left; other errors are thrown for the dialog to show.
   */
  answer: (fn: () => Promise<void>) => Promise<SaveProblem>;
}

/** Error codes that open the save-problem dialog instead of a plain notice. */
export function saveProblemOf(code: string): SaveProblem {
  switch (code) {
    case "vault.conflict":
      return "conflict";
    case "vault.missing":
      return "missing";
    case "vault.merge_conflict":
      return "merge";
    case "vault.upgrade_question":
      return "upgrade";
    case "vault.busy":
      return "busy";
    case "vault.password_changed":
      return "password";
    default:
      return null;
  }
}

/** The change is kept in the core and the save-problem dialog decides: a form must not
 *  send it again, it closes instead. */
export function keepsChange(e: unknown): boolean {
  return e instanceof ApiError && saveProblemOf(e.code) !== null;
}

const LOCKED: VaultStatus = { unlocked: false, path: null, name: null, recovery: null };

/** The core's status after a lock (it may report a recovery copy). */
const lockedStatus = () => api.vaultStatus().catch(() => LOCKED);
const EMPTY_TREE: TreeDto = { folders: [], sessions: [] };
/** Nothing of the closed vault stays on screen. */
const CLEARED = { saveProblem: null, problemWho: null, lastRefresh: null, restored: null };

export const useVault = create<VaultStore>((set, get) => ({
  status: LOCKED,
  tree: EMPTY_TREE,
  settings: null,
  saveProblem: null,
  problemWho: null,
  lastRefresh: null,
  restored: null,
  refresh: async () => {
    const status = await api.vaultStatus();
    const tree = status.unlocked ? await api.tree() : EMPTY_TREE;
    set({ status, tree });
  },
  lock: async () => {
    await api.vaultLock();
    set({ status: await lockedStatus(), tree: EMPTY_TREE, ...CLEARED });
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
  setSaveProblem: (saveProblem) => set({ saveProblem, ...(saveProblem ? {} : { problemWho: null }) }),
  mutate: async (fn) => {
    try {
      return await fn();
    } catch (e) {
      const problem = e instanceof ApiError ? saveProblemOf(e.code) : null;
      if (problem) set({ saveProblem: problem, problemWho: (e as ApiError).who });
      throw e;
    } finally {
      await get().refresh().catch(() => {});
    }
  },
  answer: async (fn) => {
    try {
      await get().mutate(fn);
    } catch (e) {
      if (keepsChange(e)) return get().saveProblem;
      throw e;
    }
    set({ saveProblem: null, problemWho: null });
    return null;
  },
}));

/** React to the core locking the vault on its own (idle, Win+L, suspend). */
export function listenForAutoLock(): Promise<() => void> {
  return listen("vault-locked", async () => {
    useVault.setState({ status: LOCKED, tree: EMPTY_TREE, ...CLEARED });
    const status = await lockedStatus();
    if (!useVault.getState().status.unlocked) useVault.setState({ status });
  });
}

/**
 * Events of the shared vault, in every window (main and tab windows): a colleague's save
 * taken over in the background, the master password changed elsewhere, a save made while
 * connecting that waits for a decision, deleted records brought back.
 */
export function listenForVaultEvents(): Promise<() => void> {
  const subs = [
    listen<LastRefresh | null>("vault-refreshed", async (e) => {
      await useVault.getState().refresh().catch(() => {});
      useVault.setState({ lastRefresh: { by: e.payload?.by ?? null, at: e.payload?.at ?? Date.now() } });
    }),
    listen("vault-password-changed", () => useVault.setState({ saveProblem: "password", problemWho: null })),
    listen<{ code: string; who: string | null } | null>("vault-save-problem", (e) => {
      const problem = saveProblemOf(e.payload?.code ?? "");
      if (problem) useVault.setState({ saveProblem: problem, problemWho: e.payload?.who ?? null });
    }),
    listen<{ names: string[] } | null>("vault-restored", (e) => {
      const names = e.payload?.names ?? [];
      if (names.length) useVault.setState({ restored: names });
    }),
  ];
  return Promise.all(subs).then((stops) => () => stops.forEach((stop) => stop()));
}
