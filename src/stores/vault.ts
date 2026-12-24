import { create } from "zustand";
import { listen } from "@tauri-apps/api/event";
import { api, ApiError } from "../api";
import type { BiometricMethod, Settings, TreeDto, VaultStatus } from "../types";

/**
 * Why the last save could not reach the file; shows the save-problem dialog. In every case
 * the change waits in the core's memory, so the dialog answers with `vault_save`,
 * `vault_resolve`, `vault_team_upgrade`, `vault_format4_upgrade` or `vault_reopen`, never by sending the original
 * command again (that could create a second record).
 * - `conflict`, `missing`: as in 1.1 (file changed by an old version, file gone)
 * - `merge`: a colleague changed the same records (`vault_conflicts`)
 * - `upgrade`: the first save asks whether to convert the vault for team use
 * - `format5`: the same question when the waiting save also writes format 5 (serial or Hyper-V session, RAK 1.6)
 * - `format4`: the first save of a team vault below format 4 asks to convert it for RAK 1.5
 * - `busy`: a colleague is writing the file right now (`problemWho`)
 * - `password`: a colleague changed the master password
 * - `rolledBack`: the file is older than the newest state this PC saw (`rollback`); the state
 *   in memory is kept and saving stays blocked until it is written back
 */
export type SaveProblem =
  "conflict" | "missing" | "merge" | "upgrade" | "format4" | "format5" | "busy" | "password" | "rolledBack" | null;

/** The revisions a rollback names: the file's and the newest this PC saw. */
export interface Rollback {
  file: number;
  mark: number;
}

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
  /** A save converted the vault file to format version 4; a new object for every such save. */
  formatRaised: { at: number } | null;
  /**
   * The file was found older than the mark and the state in memory is not yet written back.
   * Stays after "Später entscheiden" (the status bar shows it); gone once nothing is waiting
   * in the core any more (`refresh`).
   */
  rollback: Rollback | null;
  /** The master password typed at the last unlock is weak; the status line offers to change it. */
  weakPassword: boolean;
  /** The core turned Windows Hello / Touch ID off for this vault: its master password changed. */
  biometricOff: BiometricMethod | null;
  refresh: () => Promise<void>;
  /** Hide the weak-password hint until the next unlock. */
  dismissWeakPassword: () => void;
  lock: () => Promise<void>;
  loadSettings: () => Promise<Settings>;
  saveSettings: (s: Settings) => Promise<void>;
  setSaveProblem: (p: SaveProblem) => void;
  /** Run a mutating API call; flags save problems and refreshes the tree afterwards. */
  mutate: <T>(fn: () => Promise<T>) => Promise<T>;
  /**
   * Answer the save-problem dialog with `fn` (vault_save, vault_resolve, …). Saved: the
   * dialog closes, here and in every other window. Still waiting (busy again, a new
   * conflict, …): that problem's dialog. Returns the problem left; other errors are thrown
   * for the dialog to show.
   */
  answer: (fn: () => Promise<void>) => Promise<SaveProblem>;
  /**
   * Close the save-problem dialog without an answer, here and in every other window. The
   * core keeps the change and asks again with the next save; meanwhile the status bar
   * offers to save it again (`status.unsaved`).
   */
  dismissProblem: () => void;
}

/** A save problem was answered or put off in one window: the others close the dialog they
 *  show for the same waiting change. The core sends it to all windows (`vault_problem_cleared`). */
const PROBLEM_CLEARED = "vault-save-problem-cleared";
/** Tells this window's own `PROBLEM_CLEARED` from the other windows'. */
const WINDOW_ID = crypto.randomUUID();

function tellOtherWindows() {
  api.vaultProblemCleared(WINDOW_ID).catch(() => {});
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
    case "vault.format4_question":
      return "format4";
    case "vault.format5_question":
      return "format5";
    case "vault.busy":
      return "busy";
    case "vault.password_changed":
      return "password";
    case "vault.rolled_back":
      return "rolledBack";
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
/** Locks this window heard of so far: an answer asked for before the newest one is about the closed vault. */
let locks = 0;

const EMPTY_TREE: TreeDto = { folders: [], sessions: [] };
/** Nothing of the closed vault stays on screen. */
const CLEARED = {
  saveProblem: null,
  problemWho: null,
  rollback: null,
  lastRefresh: null,
  restored: null,
  formatRaised: null,
  weakPassword: false,
  biometricOff: null,
};

/** The core has locked the vault: close it here, then show what the core reports (a recovery copy). */
async function closeVault() {
  const mine = ++locks;
  useVault.setState({ status: LOCKED, tree: EMPTY_TREE, ...CLEARED });
  const status = await api.vaultStatus().catch(() => LOCKED);
  if (mine === locks && !useVault.getState().status.unlocked) useVault.setState({ status });
}

/** `{file, mark}` of a rolled-back payload or error, else null. */
function rollbackOf(v: { file?: unknown; mark?: unknown } | null | undefined): Rollback | null {
  return v && typeof v.file === "number" && typeof v.mark === "number" ? { file: v.file, mark: v.mark } : null;
}

export const useVault = create<VaultStore>((set, get) => {
  /** A saving call: flags a change left waiting, refreshes afterwards. `answering`: it
   *  answers the save-problem dialog. Once saved, the other windows hear it. */
  async function saving<T>(fn: () => Promise<T>, answering: boolean): Promise<T> {
    const mine = locks;
    const waited = get().status.unsaved === true;
    let result: T;
    try {
      result = await fn();
    } catch (e) {
      const problem = e instanceof ApiError ? saveProblemOf(e.code) : null;
      if (problem && mine === locks) {
        const rollback = rollbackOf(e as ApiError);
        set({ saveProblem: problem, problemWho: (e as ApiError).who, ...(rollback ? { rollback } : {}) });
      }
      await get()
        .refresh()
        .catch(() => {});
      throw e;
    }
    await get()
      .refresh()
      .catch(() => {});
    if (answering) set({ saveProblem: null, problemWho: null });
    // Answered, or the waiting change was saved along with this one.
    if (answering || (waited && !get().status.unsaved)) tellOtherWindows();
    return result;
  }

  return {
    status: LOCKED,
    tree: EMPTY_TREE,
    settings: null,
    saveProblem: null,
    problemWho: null,
    rollback: null,
    lastRefresh: null,
    restored: null,
    formatRaised: null,
    weakPassword: false,
    biometricOff: null,
    dismissWeakPassword: () => set({ weakPassword: false }),
    refresh: async () => {
      const mine = locks;
      const status = await api.vaultStatus();
      const tree = status.unlocked ? await api.tree() : EMPTY_TREE;
      if (mine !== locks) return;
      // Nothing waits in the core any more (written back, here or in another window): no hint.
      set({ status, tree, ...(status.unsaved ? {} : { rollback: null }) });
    },
    lock: async () => {
      await api.vaultLock();
      await closeVault();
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
    mutate: (fn) => saving(fn, false),
    answer: async (fn) => {
      try {
        await saving(fn, true);
        return null;
      } catch (e) {
        if (keepsChange(e)) return get().saveProblem;
        throw e;
      }
    },
    dismissProblem: () => {
      set({ saveProblem: null, problemWho: null });
      tellOtherWindows();
      void get()
        .refresh()
        .catch(() => {});
    },
  };
});

/** React to the core locking the vault on its own (idle, Win+L, suspend). */
export function listenForAutoLock(): Promise<() => void> {
  return listen("vault-locked", closeVault);
}

/**
 * Events of the shared vault, in every window (main and tab windows): a colleague's save
 * taken over in the background, the master password changed elsewhere, a save made while
 * connecting that waits for a decision, deleted records brought back, a save problem
 * answered or put off in another window.
 */
export function listenForVaultEvents(): Promise<() => void> {
  const subs = [
    listen<LastRefresh | null>("vault-refreshed", async (e) => {
      const mine = locks;
      // The core takes a file over only above the mark: a rollback shown before is over.
      // One reported while refreshing (a save refused meanwhile) stays.
      const rollbackShown = useVault.getState().saveProblem === "rolledBack";
      if (rollbackShown) useVault.setState({ saveProblem: null, problemWho: null });
      await useVault
        .getState()
        .refresh()
        .catch(() => {});
      if (mine === locks) useVault.setState({ lastRefresh: { by: e.payload?.by ?? null, at: e.payload?.at ?? Date.now() } });
    }),
    // A save wrote format version 4 over an older file: older RAK versions refuse it now.
    listen("vault-format-raised", () => useVault.setState({ formatRaised: { at: Date.now() } })),
    // Also while the unlock with the new password is still running.
    listen<BiometricMethod | null>("vault-biometric-off", (e) => useVault.setState({ biometricOff: e.payload })),
    listen("vault-password-changed", () => useVault.setState({ saveProblem: "password", problemWho: null })),
    // The background poll found an older file; the core kept the newer state in memory.
    listen<{ file: number; mark: number } | null>("vault-rolled-back", async (e) => {
      const rollback = rollbackOf(e.payload);
      if (!rollback) return;
      useVault.setState({ saveProblem: "rolledBack", problemWho: null, rollback });
      await useVault
        .getState()
        .refresh()
        .catch(() => {});
    }),
    listen<{ code: string; who: string | null; file?: number; mark?: number } | null>("vault-save-problem", (e) => {
      const problem = saveProblemOf(e.payload?.code ?? "");
      if (!problem) return;
      const rollback = rollbackOf(e.payload);
      useVault.setState({ saveProblem: problem, problemWho: e.payload?.who ?? null, ...(rollback ? { rollback } : {}) });
    }),
    listen<{ names: string[] } | null>("vault-restored", (e) => {
      const names = e.payload?.names ?? [];
      if (names.length) useVault.setState({ restored: names });
    }),
    // Answered or put off in another window: close the same dialog here.
    listen<{ origin: string } | null>(PROBLEM_CLEARED, (e) => {
      if (e.payload?.origin === WINDOW_ID) return;
      useVault.setState({ saveProblem: null, problemWho: null });
      return useVault
        .getState()
        .refresh()
        .catch(() => {});
    }),
  ];
  return Promise.all(subs).then((stops) => () => stops.forEach((stop) => stop()));
}
