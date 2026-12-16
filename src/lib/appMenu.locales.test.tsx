import { cleanup, render, waitFor } from "@testing-library/react";
import i18n from "i18next";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import App from "../App";
import MainWindow from "../layout/MainWindow";
import { api } from "../api";
import { __resetAppMenuForTests } from "./appMenu";
import { useTabs } from "../stores/tabs";
import { useVault } from "../stores/vault";
import type { AppMenuModel, MenuEntry } from "../types";

vi.mock("@tauri-apps/api/window", () => ({
  getCurrentWindow: () => ({ close: vi.fn(), isFullscreen: async () => false, title: async () => "RAK" }),
}));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));
vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      appMenuSet: vi.fn(async () => {}),
      vaultStatus: vi.fn(async () => ({ unlocked: false, path: null, name: null, recovery: null })),
      settingsGet: vi.fn(async () => ({ language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true })),
      autolockRemaining: vi.fn(async () => null),
      activityPing: vi.fn(async () => {}),
      treeCollapsed: vi.fn(async () => [] as string[]),
      credentialsList: vi.fn(async () => []),
      credentialMergeCandidates: vi.fn(async () => []),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
    },
  };
});
vi.stubGlobal(
  "ResizeObserver",
  class {
    observe() {}
    disconnect() {}
  },
);

/**
 * The rules of `validate` in src-tauri/src/app_menu.rs (LANGS l.54, MAX_* l.55-59, text_ok
 * l.62-65, id_ok l.68-73, shortcut_ok l.76-92, validate l.115-137), mirrored. Keep in step.
 * The Mac has no HTML menu bar: a model the core refuses leaves only the start-up menu, and
 * Settings, Credentials and Export become unreachable.
 */
const LANGS = ["en", "de", "fr", "es", "it"];
const MAX_MENUS = 8;
const MAX_APP_ENTRIES = 12;
const MAX_MENU_ENTRIES = 40;
const ID_RE = /^[a-z][a-z0-9_.-]{0,63}$/;
const SHORTCUT_RE = /^CmdOrCtrl(\+Shift)?(\+Alt)?\+([A-Z0-9,]|Backspace|Enter)$/;
const textProblem = (s: string): string | null => {
  const n = [...s].length; // characters, not UTF-16 units or bytes
  if (n < 1 || n > 80) return `length ${n}`;
  if (/[\p{Cc}\p{Cf}]/u.test(s)) return "control or format character";
  if (s.includes("&")) return "ampersand";
  return null;
};
function problems(m: AppMenuModel): string[] {
  const out: string[] = [];
  if (!LANGS.includes(m.lang)) out.push(`lang ${m.lang}`);
  if (m.menus.length > MAX_MENUS) out.push("too many menus");
  if (m.app.length > MAX_APP_ENTRIES) out.push("too many app entries");
  const ids = new Set<string>();
  const entries = (list: MenuEntry[]) => {
    for (const e of list) {
      if (e.kind !== "item") continue;
      if (!ID_RE.test(e.id)) out.push(`id ${e.id}`);
      if (ids.has(e.id)) out.push(`duplicate id ${e.id}`);
      ids.add(e.id);
      const p = textProblem(e.label);
      if (p) out.push(`label ${e.label}: ${p}`);
      if (e.shortcut !== undefined && !SHORTCUT_RE.test(e.shortcut)) out.push(`shortcut ${e.shortcut}`);
    }
  };
  entries(m.app);
  for (const menu of m.menus) {
    const p = textProblem(menu.title);
    if (p) out.push(`title ${menu.title}: ${p}`);
    if (menu.entries.length > MAX_MENU_ENTRIES) out.push(`too many entries in ${menu.title}`);
    entries(menu.entries);
  }
  return out;
}

const MAC_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15";
const last = () => vi.mocked(api.appMenuSet).mock.calls.at(-1)![0] as AppMenuModel;

describe("the checker itself", () => {
  const ok: AppMenuModel = { lang: "en", app: [{ kind: "item", id: "a.b", label: "A", enabled: true }], menus: [] };
  test("accepts_a_good_model_and_names_each_kind_of_problem", () => {
    expect(problems(ok)).toEqual([]);
    expect(problems({ ...ok, lang: "pt" })).toHaveLength(1);
    const bad = (label: string, id = "a.b", shortcut?: string) =>
      problems({ ...ok, app: [{ kind: "item", id, label, enabled: true, shortcut }] });
    expect(bad("")).toHaveLength(1);
    expect(bad("x".repeat(81))).toHaveLength(1);
    expect(bad("a&b")).toHaveLength(1);
    expect(bad("a\u200Bb")).toHaveLength(1);
    expect(bad("ok", "A.b")).toHaveLength(1);
    expect(bad("ok", "a.b", "Ctrl+L")).toHaveLength(1);
  });
});

describe.each(["en", "de", "fr", "es", "it"])("native menu models in %s", (lang) => {
  beforeEach(async () => {
    __resetAppMenuForTests();
    vi.mocked(api.appMenuSet).mockClear();
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue(MAC_UA);
    vi.stubGlobal("requestAnimationFrame", (cb: FrameRequestCallback) => {
      cb(0);
      return 0;
    });
    await i18n.changeLanguage(lang);
  });
  afterEach(async () => {
    cleanup();
    vi.restoreAllMocks();
    await i18n.changeLanguage("en");
  });

  test("the_unlocked_model_MainWindow_publishes_passes_the_cores_rules", async () => {
    useVault.setState({
      status: { unlocked: true, path: "main.rmvault", name: "main", recovery: null },
      tree: { folders: [], sessions: [] },
      settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true },
    });
    useTabs.setState({ tabs: [], activeId: null });
    render(<MainWindow onNewVault={() => {}} onOpenVault={() => {}} />);
    await waitFor(() => expect(api.appMenuSet).toHaveBeenCalled());
    const m = last();
    expect(m.lang).toBe(lang);
    expect(problems(m)).toEqual([]);
    // the whole menu is there (guards against an empty model passing the rules trivially)
    expect(m.app.length).toBe(3);
    expect(m.menus.length).toBeGreaterThanOrEqual(4);
  });

  test("the_locked_model_App_publishes_passes_the_cores_rules", async () => {
    useVault.setState({ settings: null });
    useTabs.setState({ tabs: [], activeId: null });
    render(<App />);
    await waitFor(() => expect(api.appMenuSet).toHaveBeenCalled());
    const m = last();
    expect(m.lang).toBe(lang);
    expect(problems(m)).toEqual([]);
    expect(m.app.length).toBe(2);
    expect(m.menus[0].entries.length).toBe(2);
  });
});
