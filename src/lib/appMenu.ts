import { listen } from "@tauri-apps/api/event";
import { api } from "../api";
import type { MenuDef } from "../layout/MenuBar";
import type { AppMenuModel, MenuDto, MenuEntry } from "../types";

export type { AppMenuModel, MenuDto, MenuEntry } from "../types";

export const APP_SHORTCUTS = {
  lock: "CmdOrCtrl+L",
  sidebar: "CmdOrCtrl+Shift+B",
  settings: "CmdOrCtrl+,",
} as const;

/** Native shortcuts by item id (display strings on MenuItem are for the Windows menu only). */
const SHORTCUT_BY_ID: Record<string, string> = {
  "file.lock": APP_SHORTCUTS.lock,
  "view.sidebar": APP_SHORTCUTS.sidebar,
  "tools.settings": APP_SHORTCUTS.settings,
};

/** True for the keys the native menu owns: Cmd+L, Cmd+Shift+B, Cmd+, (no Ctrl, no Alt). */
export function isAppShortcut(
  e: Pick<KeyboardEvent, "metaKey" | "ctrlKey" | "shiftKey" | "altKey" | "key">,
): boolean {
  if (!e.metaKey || e.ctrlKey || e.altKey) return false;
  const k = e.key.toLowerCase();
  if (k === "l" || k === ",") return !e.shiftKey;
  if (k === "b") return e.shiftKey;
  return false;
}

type Handlers = Map<string, () => void>;
interface Built {
  model: AppMenuModel;
  handlers: Handlers;
}

interface Opts {
  lang: string;
  t: (k: string) => string;
}

const langCode = (lang: string) => lang.slice(0, 2).toLowerCase();

function itemEntry(
  id: string,
  label: string,
  enabled: boolean,
  checked?: boolean,
): MenuEntry {
  const e: MenuEntry = { kind: "item", id, label, enabled };
  if (checked !== undefined) e.checked = checked;
  const shortcut = SHORTCUT_BY_ID[id];
  if (shortcut) e.shortcut = shortcut;
  return e;
}

export function toAppMenuModel(
  menus: MenuDef[],
  o: Opts & { dialogOpen: boolean },
): Built {
  const handlers: Handlers = new Map();
  const entryOf = (it: MenuDef["items"][number]): MenuEntry | null => {
    if (!it.id) return null;
    handlers.set(it.id, it.onSelect);
    return itemEntry(it.id, it.label, !o.dialogOpen && !it.disabled, it.checked);
  };

  const byId = new Map<string, MenuEntry>();
  const dtos: MenuDto[] = [];
  for (const m of menus) {
    if (m.key === "help") {
      for (const it of m.items) {
        const e = entryOf(it);
        if (e && e.kind === "item") byId.set(e.id, e);
      }
      continue;
    }
    const entries: MenuEntry[] = [];
    for (const it of m.items) {
      if (it.id === "file.quit") continue;
      if (it.id === "tools.settings") {
        const e = entryOf(it);
        if (e) byId.set("tools.settings", e);
        continue;
      }
      const e = entryOf(it);
      if (!e) continue;
      if (it.separatorBefore && entries.length > 0 && entries[entries.length - 1].kind !== "separator") {
        entries.push({ kind: "separator" });
      }
      entries.push(e);
    }
    if (entries.length > 0) dtos.push({ title: o.t(`menu.${m.key}`), entries });
  }
  // About, Updates and Settings move into the app (RAK) menu, in this order.
  const app = ["app.about", "app.updates", "tools.settings"].flatMap((id) => {
    const e = byId.get(id);
    return e ? [e] : [];
  });
  return { model: { lang: langCode(o.lang), app, menus: dtos }, handlers };
}

export function lockedAppMenu(
  o: Opts & {
    onAbout: () => void;
    onUpdates: () => void;
    onNewVault?: () => void;
    onOpenVault?: () => void;
  },
): Built {
  const handlers: Handlers = new Map();
  const add = (id: string, label: string, fn: () => void): MenuEntry => {
    handlers.set(id, fn);
    return itemEntry(id, label, true);
  };
  const app = [
    add("app.about", o.t("menu.about"), o.onAbout),
    add("app.updates", o.t("menu.check_updates"), o.onUpdates),
  ];
  const entries: MenuEntry[] = [];
  if (o.onNewVault) entries.push(add("file.new_vault", o.t("menu.new_vault"), o.onNewVault));
  if (o.onOpenVault) entries.push(add("file.open_vault", o.t("menu.open_vault"), o.onOpenVault));
  const menus = entries.length > 0 ? [{ title: o.t("menu.file"), entries }] : [];
  return { model: { lang: langCode(o.lang), app, menus }, handlers };
}

// ---- publisher / listener (module state is private) -----------------------

let currentHandlers: Handlers = new Map();
let enabledIds = new Set<string>();
let lastSent: string | null = null;
let lastRejected: string | null = null;
let inFlight = false;
let frameQueued = false;
let pending: { model: AppMenuModel; json: string } | null = null;

function enabledOf(model: AppMenuModel): Set<string> {
  const ids = new Set<string>();
  for (const e of [...model.app, ...model.menus.flatMap((m) => m.entries)]) {
    if (e.kind === "item" && e.enabled) ids.add(e.id);
  }
  return ids;
}

function flush(): void {
  if (inFlight || !pending) return;
  const { model, json } = pending;
  pending = null;
  if (json === lastSent || json === lastRejected) return;
  inFlight = true;
  api
    .appMenuSet(model)
    .then(
      () => {
        lastSent = json;
      },
      (err: unknown) => {
        lastRejected = json;
        console.warn("app_menu_set rejected the menu model", err);
      },
    )
    .finally(() => {
      inFlight = false;
      flush();
    });
}

/** Replace the handlers now; send the model at most once per frame and one call at a time. */
export function publishAppMenu(model: AppMenuModel, handlers: Handlers): void {
  currentHandlers = handlers;
  enabledIds = enabledOf(model);
  pending = { model, json: JSON.stringify(model) };
  if (frameQueued) return;
  frameQueued = true;
  requestAnimationFrame(() => {
    frameQueued = false;
    flush();
  });
}

/** Run the handler for a native menu click, but only if the current model has it enabled. */
export function listenAppMenu(): Promise<() => void> {
  return listen<{ id: string }>("app-menu", (e) => {
    const id = e.payload.id;
    if (!enabledIds.has(id)) return;
    currentHandlers.get(id)?.();
  });
}

/** Test only: forget all publisher state. */
export function __resetAppMenuForTests(): void {
  currentHandlers = new Map();
  enabledIds = new Set();
  lastSent = null;
  lastRejected = null;
  inFlight = false;
  frameQueued = false;
  pending = null;
}
