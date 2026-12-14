import type { MenuItem } from "./ContextMenu";
import { isMac } from "../lib/platform";
import type { TabCommand } from "../stores/tabCommands";
import type { Tab } from "../stores/tabs";

export interface TabMenuActions {
  send: (cmd: TabCommand) => void;
  duplicate: () => void;
  edit: () => void;
  close: () => void;
  closeOthers: () => void;
  /** Move the tab to a window of its own (it connects again there). */
  openInWindow: () => void;
}

export interface TabMenuContext {
  /** Number of other open tabs. */
  otherTabs: number;
  /** A recording of this tab is running. */
  recording: boolean;
  /** The menu belongs to a window that shows only this tab. */
  detached?: boolean;
}

const TERMINAL = ["ssh", "telnet", "serial"];
const DESKTOP = ["rdp", "vnc", "hyperv"];

/** Right-click menu of a tab: only the entries that make sense for its protocol and state. */
export function tabMenuItems(tab: Tab, ctx: TabMenuContext, a: TabMenuActions, t: (key: string) => string): MenuItem[] {
  if (tab.kind === "ping") return pingMenuItems(tab, ctx, a, t);
  const connected = tab.state === "connected";
  const live = connected || tab.state === "connecting";
  const items: MenuItem[] = [
    { label: t("tabmenu.end_session"), onSelect: () => a.send("disconnect"), disabled: !live },
    { label: t("tabmenu.reconnect"), onSelect: () => a.send("reconnect"), disabled: tab.state !== "disconnected" },
  ];
  if (DESKTOP.includes(tab.protocol)) {
    items.push({
      label: t("tabmenu.ctrl_alt_del"),
      onSelect: () => a.send("ctrlAltDel"),
      disabled: !connected || tab.info?.viewOnly === true,
      // A Mac keyboard has no Ctrl+Alt+Del of its own; the desktop takes ⌃⌥⌦ instead.
      ...(isMac() ? { shortcut: "⌃⌥⌦" } : {}),
    });
    items.push({ label: t("tabmenu.fullscreen"), onSelect: () => a.send("fullscreen") });
  }
  if (tab.protocol === "serial") {
    items.push(
      { label: t("tabmenu.send_break"), onSelect: () => a.send("sendBreak"), disabled: !connected },
      { label: t("tabmenu.send_password"), onSelect: () => a.send("sendPassword"), disabled: !connected },
    );
  }
  if (TERMINAL.includes(tab.protocol)) {
    items.push(
      ctx.recording
        ? { label: t("tabmenu.record_stop"), onSelect: () => a.send("recordStop") }
        : { label: t("tabmenu.record_start"), onSelect: () => a.send("recordStart"), disabled: !connected },
    );
    if (tab.sessionId) items.push({ label: t("tabmenu.save_font_size"), onSelect: () => a.send("saveFontSize") });
  }
  items.push({ label: t("tabmenu.duplicate"), onSelect: a.duplicate, separatorBefore: true });
  if (!ctx.detached) items.push({ label: t("tabmenu.open_in_window"), onSelect: a.openInWindow });
  if (tab.sessionId) items.push({ label: t("tabmenu.edit"), onSelect: a.edit });
  items.push({ label: t("tabmenu.close"), onSelect: a.close, separatorBefore: true });
  if (!ctx.detached) {
    items.push({ label: t("tabmenu.close_others"), onSelect: a.closeOthers, disabled: ctx.otherTabs === 0 });
  }
  return items;
}

/** A ping tab has no session to end, record or duplicate: window, edit and close only. */
function pingMenuItems(tab: Tab, ctx: TabMenuContext, a: TabMenuActions, t: (key: string) => string): MenuItem[] {
  const items: MenuItem[] = [];
  if (!ctx.detached) items.push({ label: t("tabmenu.open_in_window"), onSelect: a.openInWindow });
  if (tab.sessionId) items.push({ label: t("tabmenu.edit"), onSelect: a.edit });
  items.push({ label: t("tabmenu.close"), onSelect: a.close, separatorBefore: items.length > 0 });
  if (!ctx.detached) {
    items.push({ label: t("tabmenu.close_others"), onSelect: a.closeOthers, disabled: ctx.otherTabs === 0 });
  }
  return items;
}
