import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AppMenuModel, MenuEntry } from "../types";
import type { MenuDef } from "../layout/MenuBar";

const appMenuSet = vi.fn();
vi.mock("../api", () => ({ api: { appMenuSet: (m: AppMenuModel) => appMenuSet(m) } }));
let eventCb: ((e: { payload: { id: string } }) => void) | null = null;
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (_n: string, cb: (e: { payload: { id: string } }) => void) => {
    eventCb = cb;
    return () => {
      eventCb = null;
    };
  }),
}));

import {
  APP_SHORTCUTS,
  __resetAppMenuForTests,
  isAppShortcut,
  listenAppMenu,
  lockedAppMenu,
  publishAppMenu,
  toAppMenuModel,
} from "./appMenu";

const t = (k: string) => k;
const noop = () => {};
const item = (id: string | undefined, extra: Record<string, unknown> = {}) => ({
  id,
  label: `L ${id}`,
  onSelect: noop,
  ...extra,
});

function fixture(sidebar = true): MenuDef[] {
  return [
    {
      key: "file",
      items: [
        item("file.new_vault"),
        item("file.open_vault"),
        item("file.export", { separatorBefore: true }),
        item("file.change_password"),
        item("file.restore"),
        item("file.export_sessions"),
        item("file.import_sessions"),
        item("file.audit"),
        item("file.lock", { shortcut: "Ctrl+L", separatorBefore: true }),
        item("file.quit", { separatorBefore: true }),
      ],
    },
    {
      key: "session",
      items: [
        item("session.new"),
        item("session.new_folder"),
        item("session.edit", { disabled: true, separatorBefore: true }),
        item("session.duplicate", { disabled: true }),
        item("session.delete", { disabled: true }),
      ],
    },
    { key: "view", items: [item("view.sidebar", { checked: sidebar })] },
    {
      key: "tools",
      items: [
        item("tools.credentials"),
        item("tools.known_hosts"),
        item("tools.settings", { separatorBefore: true }),
      ],
    },
    { key: "help", items: [item("app.updates"), item("app.about")] },
  ] as MenuDef[];
}

function allEntries(m: AppMenuModel): MenuEntry[] {
  return [...m.app, ...m.menus.flatMap((x) => x.entries)];
}
function allItems(m: AppMenuModel) {
  return allEntries(m).flatMap((e) => (e.kind === "item" ? [e] : []));
}

/** Small TS mirror of the Rust validator. */
function violations(m: AppMenuModel): string[] {
  const v: string[] = [];
  if (!["en", "de", "fr", "es", "it"].includes(m.lang)) v.push("lang");
  if (m.menus.length > 8) v.push("menus>8");
  if (m.app.length > 12) v.push("app>12");
  // eslint-disable-next-line no-control-regex -- the test looks for control characters
  const text = (s: string) => s.length >= 1 && s.length <= 80 && !/[\u0000-\u001f\u007f-\u009f]/.test(s);
  const ids = new Set<string>();
  const check = (es: MenuEntry[], where: string) => {
    es.forEach((e, i) => {
      if (e.kind === "separator") {
        if (i === 0 || i === es.length - 1) v.push(`${where}: edge separator`);
        if (es[i - 1]?.kind === "separator") v.push(`${where}: double separator`);
        return;
      }
      if (!/^[a-z][a-z0-9_.-]{0,63}$/.test(e.id)) v.push(`id ${e.id}`);
      if (ids.has(e.id)) v.push(`dup ${e.id}`);
      ids.add(e.id);
      if (!text(e.label)) v.push(`label ${e.id}`);
      if (e.shortcut !== undefined && !/^CmdOrCtrl(\+Shift)?(\+Alt)?\+([A-Z0-9,]|Backspace|Enter)$/.test(e.shortcut))
        v.push(`shortcut ${e.id}`);
    });
  };
  check(m.app, "app");
  m.menus.forEach((x) => {
    if (!text(x.title)) v.push("title");
    if (x.entries.length > 40) v.push("entries>40");
    check(x.entries, x.title);
  });
  return v;
}

beforeEach(() => {
  __resetAppMenuForTests();
  appMenuSet.mockReset();
  appMenuSet.mockResolvedValue(undefined);
  eventCb = null;
});
afterEach(() => vi.unstubAllGlobals());

describe("toAppMenuModel", () => {
  const build = (o: Partial<{ lang: string; dialogOpen: boolean }> = {}, sidebar = true) =>
    toAppMenuModel(fixture(sidebar), { lang: "de", t, dialogOpen: false, ...o });

  it("maps the real menu shape", () => {
    const { model } = build();
    expect(model.menus.map((m) => m.title)).toEqual(["menu.file", "menu.session", "menu.view", "menu.tools"]);
    expect(model.app.map((e) => (e.kind === "item" ? e.id : "-"))).toEqual([
      "app.about",
      "app.updates",
      "tools.settings",
    ]);
    const items = allItems(model);
    expect(items.find((i) => i.id === "tools.settings")?.shortcut).toBe("CmdOrCtrl+,");
    expect(items.find((i) => i.id === "file.lock")?.shortcut).toBe(APP_SHORTCUTS.lock);
    expect(items.find((i) => i.id === "view.sidebar")?.shortcut).toBe("CmdOrCtrl+Shift+B");
    expect(items.find((i) => i.id === "view.sidebar")?.checked).toBe(true);
    expect(build({}, false).model.menus[2].entries[0]).toMatchObject({ checked: false });
    expect(items.find((i) => i.id === "file.quit")).toBeUndefined();
    const ids = items.map((i) => i.id);
    expect(new Set(ids).size).toBe(ids.length);
    ids.forEach((id) => expect(id).toMatch(/^[a-z][a-z0-9_.-]{0,63}$/));
    expect(build().handlers.has("file.quit")).toBe(false);
    expect(build().handlers.has("tools.settings")).toBe(true);
  });

  it("respects per-item disabled and turns separatorBefore into separators", () => {
    const { model } = build();
    const session = model.menus[1].entries;
    expect(session.map((e) => (e.kind === "item" ? e.id : "-"))).toEqual([
      "session.new",
      "session.new_folder",
      "-",
      "session.edit",
      "session.duplicate",
      "session.delete",
    ]);
    expect(allItems(model).find((i) => i.id === "session.edit")?.enabled).toBe(false);
    expect(allItems(model).find((i) => i.id === "session.new")?.enabled).toBe(true);
  });

  it("disables every item while a dialog is open", () => {
    const { model } = build({ dialogOpen: true });
    const items = allItems(model);
    expect(items.length).toBeGreaterThan(0);
    items.forEach((i) => expect(i.enabled).toBe(false));
  });

  it("sends only the first two letters of the language, lower-cased", () => {
    expect(build({ lang: "de-AT" }).model.lang).toBe("de");
    expect(build({ lang: "FR" }).model.lang).toBe("fr");
    expect(lockedAppMenu({ lang: "es-MX", t, onAbout: noop, onUpdates: noop }).model.lang).toBe("es");
  });

  it("never leads or doubles a separator, skips id-less items and drops empty menus", () => {
    const menus = [
      { key: "file", items: [item(undefined), item("a.b", { separatorBefore: true }), item("a.c", { separatorBefore: true })] },
      { key: "view", items: [item(undefined)] },
    ] as MenuDef[];
    const { model } = toAppMenuModel(menus, { lang: "en", t, dialogOpen: false });
    expect(model.menus).toHaveLength(1);
    expect(model.menus[0].entries.map((e) => e.kind)).toEqual(["item", "separator", "item"]);
  });

  it("produces models the Rust validator accepts", () => {
    for (const dialogOpen of [false, true]) {
      expect(violations(build({ dialogOpen }).model)).toEqual([]);
    }
    expect(
      violations(
        lockedAppMenu({ lang: "en", t, onAbout: noop, onUpdates: noop, onNewVault: noop, onOpenVault: noop }).model,
      ),
    ).toEqual([]);
    expect(violations(lockedAppMenu({ lang: "en", t, onAbout: noop, onUpdates: noop }).model)).toEqual([]);
  });
});

describe("lockedAppMenu", () => {
  it("offers only About, Updates and what is given", () => {
    const { model, handlers } = lockedAppMenu({ lang: "en", t, onAbout: noop, onUpdates: noop, onNewVault: noop });
    expect(allItems(model).map((i) => i.id)).toEqual(["app.about", "app.updates", "file.new_vault"]);
    expect([...handlers.keys()].sort()).toEqual(["app.about", "app.updates", "file.new_vault"]);
    allItems(model).forEach((i) => expect(i.enabled).toBe(true));
  });
  it("has no menus at all without vault callbacks", () => {
    expect(lockedAppMenu({ lang: "en", t, onAbout: noop, onUpdates: noop }).model.menus).toEqual([]);
  });
});

describe("isAppShortcut", () => {
  const e = (o: Record<string, unknown>) => ({ metaKey: false, ctrlKey: false, shiftKey: false, altKey: false, key: "", ...o }) as never;
  it("accepts the three app shortcuts", () => {
    expect(isAppShortcut(e({ metaKey: true, key: "l" }))).toBe(true);
    expect(isAppShortcut(e({ metaKey: true, shiftKey: true, key: "B" }))).toBe(true);
    expect(isAppShortcut(e({ metaKey: true, key: "," }))).toBe(true);
  });
  it("rejects everything else", () => {
    expect(isAppShortcut(e({ metaKey: true, key: "q" }))).toBe(false);
    expect(isAppShortcut(e({ metaKey: true, key: "h" }))).toBe(false);
    expect(isAppShortcut(e({ metaKey: true, key: "m" }))).toBe(false);
    expect(isAppShortcut(e({ metaKey: true, shiftKey: true, key: "L" }))).toBe(false);
    expect(isAppShortcut(e({ ctrlKey: true, key: "l" }))).toBe(false);
    expect(isAppShortcut(e({ metaKey: true, altKey: true, key: "l" }))).toBe(false);
    expect(isAppShortcut(e({ metaKey: true, ctrlKey: true, key: "l" }))).toBe(false);
  });
});

describe("publishAppMenu", () => {
  let frames: (() => void)[] = [];
  const runFrame = () => {
    const f = frames;
    frames = [];
    f.forEach((fn) => fn());
  };
  const flushMicro = async () => {
    for (let i = 0; i < 5; i++) await Promise.resolve();
  };
  const mk = (n: string): AppMenuModel => ({
    lang: "en",
    app: [{ kind: "item", id: "app.about", label: n, enabled: true }],
    menus: [],
  });
  const noHandlers = () => new Map<string, () => void>();

  beforeEach(() => {
    frames = [];
    vi.stubGlobal("requestAnimationFrame", (fn: () => void) => {
      frames.push(fn);
      return frames.length;
    });
  });

  it("sends once for two publishes in one frame, the newest", async () => {
    publishAppMenu(mk("A"), noHandlers());
    publishAppMenu(mk("B"), noHandlers());
    expect(appMenuSet).not.toHaveBeenCalled();
    runFrame();
    expect(appMenuSet).toHaveBeenCalledTimes(1);
    expect(appMenuSet).toHaveBeenCalledWith(mk("B"));
  });

  it("does not send the same model again", async () => {
    publishAppMenu(mk("A"), noHandlers());
    runFrame();
    await flushMicro();
    publishAppMenu(mk("A"), noHandlers());
    runFrame();
    expect(appMenuSet).toHaveBeenCalledTimes(1);
  });

  it("does not retry a rejected model, logs once, and sends a different one", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    appMenuSet.mockRejectedValueOnce({ code: "input.invalid" });
    publishAppMenu(mk("A"), noHandlers());
    runFrame();
    await flushMicro();
    publishAppMenu(mk("A"), noHandlers());
    runFrame();
    await flushMicro();
    expect(appMenuSet).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenCalledTimes(1);
    publishAppMenu(mk("B"), noHandlers());
    runFrame();
    expect(appMenuSet).toHaveBeenCalledTimes(2);
    warn.mockRestore();
  });

  it("(a) sends B only after A settles", async () => {
    let resolveA!: () => void;
    appMenuSet.mockReturnValueOnce(new Promise<void>((r) => (resolveA = r)));
    publishAppMenu(mk("A"), noHandlers());
    runFrame();
    publishAppMenu(mk("B"), noHandlers());
    runFrame();
    expect(appMenuSet).toHaveBeenCalledTimes(1);
    resolveA();
    await flushMicro();
    expect(appMenuSet).toHaveBeenCalledTimes(2);
    expect(appMenuSet).toHaveBeenLastCalledWith(mk("B"));
  });

  it("(b) A in flight, then B, then C: only C follows", async () => {
    let resolveA!: () => void;
    appMenuSet.mockReturnValueOnce(new Promise<void>((r) => (resolveA = r)));
    publishAppMenu(mk("A"), noHandlers());
    runFrame();
    publishAppMenu(mk("B"), noHandlers());
    runFrame();
    publishAppMenu(mk("C"), noHandlers());
    runFrame();
    resolveA();
    await flushMicro();
    expect(appMenuSet.mock.calls.map((c) => c[0].app[0].label)).toEqual(["A", "C"]);
  });

  it("(c) a rejected A still lets the pending B through", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    let rejectA!: (e: unknown) => void;
    appMenuSet.mockReturnValueOnce(new Promise<void>((_, rj) => (rejectA = rj)));
    publishAppMenu(mk("A"), noHandlers());
    runFrame();
    publishAppMenu(mk("B"), noHandlers());
    runFrame();
    rejectA({ code: "input.invalid" });
    await flushMicro();
    expect(appMenuSet.mock.calls.map((c) => c[0].app[0].label)).toEqual(["A", "B"]);
    expect(warn).toHaveBeenCalledTimes(1);
    warn.mockRestore();
  });

  it("does not resend a pending model equal to the one that just settled", async () => {
    let resolveA!: () => void;
    appMenuSet.mockReturnValueOnce(new Promise<void>((r) => (resolveA = r)));
    publishAppMenu(mk("A"), noHandlers());
    runFrame();
    publishAppMenu(mk("B"), noHandlers());
    runFrame();
    publishAppMenu(mk("A"), noHandlers());
    runFrame();
    resolveA();
    await flushMicro();
    expect(appMenuSet).toHaveBeenCalledTimes(1);
  });
});

describe("listenAppMenu", () => {
  const fire = (id: string) => eventCb?.({ payload: { id } });
  const model = (enabled: boolean): AppMenuModel => ({
    lang: "en",
    app: [{ kind: "item", id: "app.about", label: "About", enabled }],
    menus: [],
  });

  beforeEach(() => {
    vi.stubGlobal("requestAnimationFrame", () => 0);
  });

  it("runs the handler of a known enabled id and ignores unknown ids", async () => {
    const h = vi.fn();
    publishAppMenu(model(true), new Map([["app.about", h]]));
    const un = await listenAppMenu();
    fire("nope");
    expect(h).not.toHaveBeenCalled();
    fire("app.about");
    expect(h).toHaveBeenCalledTimes(1);
    un();
  });

  it("ignores a stale click on an item that is disabled in the current model", async () => {
    const h = vi.fn();
    publishAppMenu(model(false), new Map([["app.about", h]]));
    await listenAppMenu();
    fire("app.about");
    expect(h).not.toHaveBeenCalled();
  });

  it("uses the handlers of the latest publish", async () => {
    const old = vi.fn();
    const cur = vi.fn();
    publishAppMenu(model(true), new Map([["app.about", old]]));
    publishAppMenu(model(true), new Map([["app.about", cur]]));
    await listenAppMenu();
    fire("app.about");
    expect(old).not.toHaveBeenCalled();
    expect(cur).toHaveBeenCalledTimes(1);
  });
});
