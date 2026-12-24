import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { api, installActivityTracking } from "../api";
import ConflictDialog from "../components/ConflictDialog";
import { isAppShortcut } from "../lib/appMenu";
import { addressText } from "../lib/dialogText";
import { PaneActive } from "../lib/paneActive";
import { isMac } from "../lib/platform";
import { tabCommands } from "../stores/tabCommands";
import { useTabs, type Tab } from "../stores/tabs";
import { listenForAutoLock, listenForVaultEvents, useVault } from "../stores/vault";
import PingTab from "../tabs/PingTab";
import { tabRenderers } from "../tabs/registry";
import ContextMenu, { type MenuItem } from "./ContextMenu";
import MacDragStrip from "./MacDragStrip";
import PromptLayer from "./PromptLayer";
import StatusBar from "./StatusBar";
import TabBar from "./TabBar";
import { tabMenuItems } from "./tabMenu";

/**
 * A window of its own for one tab ("Open in new window"), e.g. on a second monitor. It
 * connects by itself; the vault and the connections live in the core, shared with the main
 * window. While the vault is locked the window shows only a note; unlocking happens in the main
 * window. Background refreshes and save problems are shown here as well. Closing the last tab
 * closes the window.
 */
export default function DetachedWindow() {
  const { t } = useTranslation();
  const tabs = useTabs();
  const status = useVault((s) => s.status);
  const [menu, setMenu] = useState<{ x: number; y: number; items: MenuItem[] } | null>(null);
  const [opened, setOpened] = useState(false);

  useEffect(() => {
    const stopTracking = installActivityTracking();
    const refresh = () =>
      useVault
        .getState()
        .refresh()
        .catch(() => {});
    void refresh();
    // A colleague's save and the save-problem dialogs reach this window too (a zoom saved
    // here can ask the team-upgrade question); locking closes such a dialog.
    const subs = [listenForAutoLock(), listen("vault-unlocked", refresh), listenForVaultEvents()];
    // StrictMode (dev) starts this effect twice: only the run still mounted opens the tab.
    let cancelled = false;
    api
      .windowTabSpec()
      .then((spec) => {
        if (!spec || cancelled) return;
        // A ping tab pings again from here (the old window stopped its run on close).
        if (spec.kind === "ping") {
          useTabs.getState().open({
            id: crypto.randomUUID(),
            kind: "ping",
            sessionId: spec.sessionId,
            protocol: spec.protocol,
            title: spec.title,
            state: "connecting",
          });
          setOpened(true);
          return;
        }
        useTabs.getState().open({
          id: crypto.randomUUID(),
          sessionId: spec.sessionId,
          protocol: spec.protocol,
          title: spec.title,
          state: "placeholder",
          target: spec.target ?? undefined,
          info: { target: spec.target ? addressText(spec.target) : undefined },
        });
        setOpened(true);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      stopTracking();
      subs.forEach((s) => s.then((f) => f()).catch(() => {}));
    };
  }, []);

  // macOS: the native menu's shortcuts (⌘L, ⌘⇧B, ⌘,) must not act on the main window from here.
  useEffect(() => {
    if (!isMac()) return;
    const onKey = (e: KeyboardEvent) => {
      if (isAppShortcut(e)) e.preventDefault();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // The last tab closed: the window has nothing left to show.
  useEffect(() => {
    if (opened && tabs.tabs.length === 0)
      getCurrentWindow()
        .close()
        .catch(() => {});
  }, [opened, tabs.tabs.length]);

  const locked = !status.unlocked;
  // As in the main window: the menu could still end the session or start a recording.
  useEffect(() => {
    if (locked) setMenu(null);
  }, [locked]);
  const active = tabs.tabs.find((x) => x.id === tabs.activeId);

  const openTabMenu = (tab: Tab, x: number, y: number) =>
    setMenu({
      x,
      y,
      items: tabMenuItems(
        tab,
        { otherTabs: 0, recording: !!tab.info?.recording, detached: true },
        {
          send: (cmd) => tabCommands.send(tab.id, cmd),
          duplicate: () =>
            api
              .openTabWindow({
                protocol: tab.protocol,
                title: tab.title,
                sessionId: tab.sessionId,
                target: tab.target ?? null,
                ...(tab.kind ? { kind: tab.kind } : {}),
              })
              .catch(() => {}),
          edit: () => {},
          close: () => tabs.close(tab.id),
          closeOthers: () => {},
          openInWindow: () => {},
        },
        t,
      ),
    });

  return (
    <div className={`main-window detached-window${locked ? " locked" : ""}`}>
      {isMac() && <MacDragStrip />}
      <main className="tab-area">
        <div className="detached-tabs" inert={locked || undefined}>
          <TabBar onTabContextMenu={openTabMenu} />
          <div className="tab-content">
            {tabs.tabs.map((tb) => {
              const R = tb.kind === "ping" ? PingTab : tabRenderers[tb.protocol];
              return (
                <div key={tb.id} role="tabpanel" className="tab-pane" hidden={tb.id !== tabs.activeId}>
                  <PaneActive.Provider value={!locked && tb.id === tabs.activeId}>
                    <R tab={tb} />
                  </PaneActive.Provider>
                </div>
              );
            })}
          </div>
        </div>
        {locked && (
          <div className="detached-locked" role="status">
            <p>{t("detached.locked")}</p>
          </div>
        )}
      </main>
      <StatusBar />
      <PromptLayer tab={active} locked={locked} />
      {menu && <ContextMenu x={menu.x} y={menu.y} items={menu.items} onClose={() => setMenu(null)} />}
      {!locked && <ConflictDialog />}
    </div>
  );
}
