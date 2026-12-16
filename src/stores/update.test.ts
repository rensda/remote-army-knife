import { listenForUpdateEvents, useUpdate } from "./update";
import type { UpdateCheck } from "../types";

const listeners = vi.hoisted(() => new Map<string, (e: { payload: unknown }) => unknown>());
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: (e: { payload: unknown }) => unknown) => {
    listeners.set(name, cb);
    return () => listeners.delete(name);
  }),
}));

const found: UpdateCheck = {
  status: "available",
  current: "1.3.0",
  version: "1.4.0",
  released: "2026-12-01",
  notes: "n",
  action: "install",
};

beforeEach(() => useUpdate.setState({ available: null, progress: null }));

test("update_events_fill_the_store_and_stop_cleanly", async () => {
  const stop = await listenForUpdateEvents();
  await listeners.get("update-available")!({ payload: found });
  expect(useUpdate.getState().available).toEqual(found);
  await listeners.get("update-progress")!({ payload: { received: 5, total: 10 } });
  expect(useUpdate.getState().progress).toEqual({ received: 5, total: 10 });
  stop();
  expect(listeners.size).toBe(0);
});

test("an_event_that_is_not_available_is_ignored", async () => {
  await listenForUpdateEvents();
  await listeners.get("update-available")!({ payload: { ...found, status: "upToDate" } });
  expect(useUpdate.getState().available).toBeNull();
});
