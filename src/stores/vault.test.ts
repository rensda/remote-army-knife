import { api } from "../api";
import { useVault } from "./vault";

vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));
vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, vaultLock: vi.fn(async () => {}), vaultStatus: vi.fn() } };
});

test("lock_keeps_the_recovery_copy_the_core_reports", async () => {
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: false, path: null, name: null, recovery: "C:\\r\\v-1.rmvault" });
  await useVault.getState().lock();
  expect(useVault.getState().status.recovery).toBe("C:\\r\\v-1.rmvault");
  expect(useVault.getState().status.unlocked).toBe(false);
});
