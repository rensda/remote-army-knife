import { vi } from "vitest";

const ping = vi.fn(async () => {});
vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn(async () => ping()) }));

test("activity tracking sees keys even when an inner element stops propagation", async () => {
  const { installActivityTracking } = await import("./api");
  const stop = installActivityTracking(window);
  const inner = document.createElement("div");
  document.body.appendChild(inner);
  inner.addEventListener("keydown", (e) => e.stopPropagation());
  inner.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true }));
  stop();
  expect(ping).toHaveBeenCalledTimes(1);
});

test("appMenuSet calls the app_menu_set command", async () => {
  const { invoke } = await import("@tauri-apps/api/core");
  const { api } = await import("./api");
  const model = { lang: "de", app: [], menus: [] };
  await api.appMenuSet(model);
  expect(invoke).toHaveBeenLastCalledWith("app_menu_set", { model });
});
