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

test("setMenuLanguage calls the set_menu_language command", async () => {
  const { invoke } = await import("@tauri-apps/api/core");
  const { api } = await import("./api");
  await api.setMenuLanguage("de");
  expect(invoke).toHaveBeenLastCalledWith("set_menu_language", { lang: "de" });
});
