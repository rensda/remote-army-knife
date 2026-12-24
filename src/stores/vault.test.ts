import { api, ApiError } from "../api";
import type { TreeDto, VaultStatus } from "../types";
import { listenForAutoLock, listenForVaultEvents, useVault } from "./vault";

const listeners = vi.hoisted(() => new Map<string, (e: { payload: unknown }) => unknown>());
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: (e: { payload: unknown }) => unknown) => {
    listeners.set(name, cb);
    return () => listeners.delete(name);
  }),
}));
vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, vaultLock: vi.fn(async () => {}), vaultStatus: vi.fn(), tree: vi.fn() } };
});

beforeEach(() => {
  vi.clearAllMocks();
  useVault.setState({ saveProblem: null, problemWho: null, lastRefresh: null, restored: null });
});

test("lock_keeps_the_recovery_copy_the_core_reports", async () => {
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: false, path: null, name: null, recovery: "C:\\r\\v-1.rmvault" });
  await useVault.getState().lock();
  expect(useVault.getState().status.recovery).toBe("C:\\r\\v-1.rmvault");
  expect(useVault.getState().status.unlocked).toBe(false);
});

test("refresh_event_reloads_the_tree_and_sets_the_status_line", async () => {
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: true, path: "v", name: "v", recovery: null });
  vi.mocked(api.tree).mockResolvedValue({
    folders: [],
    sessions: [
      {
        id: "s1",
        folderId: null,
        name: "web01",
        protocol: "ssh",
        host: "web01",
        port: 22,
        username: null,
        favorite: false,
        authKind: "none",
      },
    ],
  });
  const stop = await listenForVaultEvents();
  await listeners.get("vault-refreshed")!({ payload: { by: "b@pc2", at: 1_764_430_800_000 } });
  expect(api.tree).toHaveBeenCalledTimes(1);
  expect(useVault.getState().tree.sessions.map((s) => s.name)).toEqual(["web01"]);
  expect(useVault.getState().lastRefresh).toEqual({ by: "b@pc2", at: 1_764_430_800_000 });
  stop();
  expect(listeners.size).toBe(0);
});

test("a_refresh_after_a_rollback_closes_the_rollback_message", async () => {
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: true, path: "v", name: "v", recovery: null });
  vi.mocked(api.tree).mockResolvedValue({ folders: [], sessions: [] });
  await listenForVaultEvents();
  await listeners.get("vault-rolled-back")!({ payload: { file: 7, mark: 8 } });
  expect(useVault.getState().saveProblem).toBe("rolledBack");
  // The core takes over a refreshed file only once it is back at or above the mark.
  await listeners.get("vault-refreshed")!({ payload: { by: "a@pc1", at: 1_764_430_800_000 } });
  expect(useVault.getState().saveProblem).toBeNull();
  // Any other open problem stays.
  useVault.setState({ saveProblem: "busy", problemWho: "a@pc1" });
  await listeners.get("vault-refreshed")!({ payload: { by: "a@pc1", at: 1_764_430_800_001 } });
  expect(useVault.getState().saveProblem).toBe("busy");
});

test("a_rollback_reported_while_refreshing_stays_open", async () => {
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: true, path: "v", name: "v", recovery: null });
  vi.mocked(api.tree).mockImplementation(async () => {
    useVault.setState({ saveProblem: "rolledBack" }); // a save in this window was refused meanwhile
    return { folders: [], sessions: [] };
  });
  await listenForVaultEvents();
  await listeners.get("vault-refreshed")!({ payload: { by: "a@pc1", at: 1_764_430_800_000 } });
  expect(useVault.getState().saveProblem).toBe("rolledBack");
});

test("biometric_unlock_turned_off_by_the_core_is_remembered_until_the_lock", async () => {
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: false, path: null, name: null, recovery: null });
  await listenForVaultEvents();
  await listenForAutoLock();
  await listeners.get("vault-biometric-off")!({ payload: "windowsHello" });
  expect(useVault.getState().biometricOff).toBe("windowsHello");
  await listeners.get("vault-locked")!({ payload: null });
  expect(useVault.getState().biometricOff).toBeNull();
});

test("the_status_asked_for_after_a_lock_is_dropped_when_the_vault_locks_again", async () => {
  await listenForAutoLock();
  let reply!: (status: VaultStatus) => void;
  vi.mocked(api.vaultStatus).mockReturnValueOnce(new Promise((resolve) => (reply = resolve)));
  const first = listeners.get("vault-locked")!({ payload: null });
  // unlocked and locked again before the reply is here
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: false, path: null, name: null, recovery: null });
  await listeners.get("vault-locked")!({ payload: null });
  reply({ unlocked: true, path: "v", name: "v", recovery: null });
  await first;
  expect(useVault.getState().status.unlocked).toBe(false);
});

test("the_status_lock_asks_for_is_dropped_when_the_vault_locks_again", async () => {
  await listenForAutoLock();
  let reply!: (status: VaultStatus) => void;
  vi.mocked(api.vaultStatus).mockReturnValueOnce(new Promise((resolve) => (reply = resolve)));
  const first = useVault.getState().lock();
  await vi.waitFor(() => expect(reply).toBeDefined());
  // unlocked and locked again before the reply is here
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: false, path: null, name: null, recovery: null });
  await listeners.get("vault-locked")!({ payload: null });
  reply({ unlocked: true, path: "v", name: "v", recovery: null });
  await first;
  expect(useVault.getState().status.unlocked).toBe(false);
});

test("a_refresh_the_lock_overtakes_leaves_no_note_of_the_closed_vault", async () => {
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: true, path: "v", name: "v", recovery: null });
  await listenForVaultEvents();
  await listenForAutoLock();
  let reply!: (tree: TreeDto) => void;
  vi.mocked(api.tree).mockReturnValueOnce(new Promise((resolve) => (reply = resolve)));
  const refreshed = listeners.get("vault-refreshed")!({ payload: { by: "b@pc2", at: 1_764_430_800_000 } });
  await vi.waitFor(() => expect(reply).toBeDefined());
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: false, path: null, name: null, recovery: null });
  await listeners.get("vault-locked")!({ payload: null });
  reply({ folders: [], sessions: [] });
  await refreshed;
  expect(useVault.getState().lastRefresh).toBeNull();
});

test("a_save_refused_after_the_lock_opens_no_dialog", async () => {
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: false, path: null, name: null, recovery: null });
  await listenForAutoLock();
  const refusal = new ApiError("vault.rolled_back", "b@pc2", 7, 8);
  let refuse!: (e: ApiError) => void;
  const save = useVault.getState().mutate(() => new Promise<void>((_, reject) => (refuse = reject)));
  await listeners.get("vault-locked")!({ payload: null });
  refuse(refusal);
  await expect(save).rejects.toBe(refusal);
  expect(useVault.getState()).toMatchObject({ saveProblem: null, problemWho: null, rollback: null });
  // without a lock in between it does
  await expect(useVault.getState().mutate(() => Promise.reject(refusal))).rejects.toBe(refusal);
  expect(useVault.getState()).toMatchObject({ saveProblem: "rolledBack", problemWho: "b@pc2" });
});

test("waiting_change_events_open_the_matching_dialog", async () => {
  await listenForVaultEvents();
  await listeners.get("vault-save-problem")!({ payload: { code: "vault.busy", who: "b@pc2" } });
  expect(useVault.getState().saveProblem).toBe("busy");
  expect(useVault.getState().problemWho).toBe("b@pc2");
  await listeners.get("vault-password-changed")!({ payload: null });
  expect(useVault.getState().saveProblem).toBe("password");
  // a connect-time save that failed for another reason opens nothing
  useVault.setState({ saveProblem: null });
  await listeners.get("vault-save-problem")!({ payload: { code: "vault.io", who: null } });
  expect(useVault.getState().saveProblem).toBeNull();
});
