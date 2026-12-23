import { api } from "../api";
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
