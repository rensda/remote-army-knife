import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { api, ApiError } from "../api";
import {
  AboutDialog,
  ChangePasswordDialog,
  ConfirmDialog,
  FolderDialog,
  FolderStyleDialog,
  SettingsDialog,
} from "../dialogs/SimpleDialogs";
import UpdateDialog from "../dialogs/UpdateDialog";
import { useUpdate } from "../stores/update";
import type { LockHolder, UpdateCheck } from "../types";
import LockHolderNotice from "../components/LockHolderNotice";
import KnownHostsDialog from "../dialogs/KnownHostsDialog";
import CredentialsDialog from "../dialogs/CredentialsDialog";
import AuditLogDialog from "../dialogs/AuditLogDialog";
import ImportDialog, { ExportSessionsDialog } from "../dialogs/ImportDialog";
import RestoreBackupDialog from "../dialogs/RestoreBackupDialog";
import SessionEditor from "../dialogs/SessionEditor";
import { useSshPrompts } from "../stores/sshPrompts";
import { errorKey } from "../i18n";
import { biometricName } from "../lib/biometric";
import { addressText } from "../lib/dialogText";
import type { QuickTarget } from "../lib/quickConnect";
import { pickExistingVault, pickNewVaultLocation, pickSessionsImport, vaultName } from "../lib/vaultFiles";
import { useTabs } from "../stores/tabs";
import { saveProblemOf, useVault } from "../stores/vault";
import PingTab from "../tabs/PingTab";
import { tabRenderers } from "../tabs/registry";
import ContextMenu, { type MenuItem } from "./ContextMenu";
import PromptLayer from "./PromptLayer";
import { tabMenuItems } from "./tabMenu";
import { tabCommands } from "../stores/tabCommands";
import type { Tab } from "../stores/tabs";
import MacToolbar from "./MacToolbar";
import MenuBar, { type MenuDef } from "./MenuBar";
import { useTestBuild } from "../lib/testBuild";
import SessionTree, { type Selection } from "./SessionTree";
import StatusBar from "./StatusBar";
import TabBar from "./TabBar";
import { isMac, primaryMod, shortcutLabel } from "../lib/platform";
import { publishAppMenu, toAppMenuModel } from "../lib/appMenu";
import { PaneActive } from "../lib/paneActive";
import { useOpenModals } from "../stores/openModals";

interface Props {
  onNewVault: () => void;
  onOpenVault: (path: string) => void;
  /** Vault locked: stay mounted (connections keep running) but take no input. */
  locked?: boolean;
  /** Another PC/process has the vault open too: a dismissible hint under the menu bar / toolbar. */
  lockHolder?: LockHolder | null;
  onDismissLockHolder?: () => void;
}

/** What the session editor (Task 11) should open: an existing session or a new one in a folder. */
export type EditTarget = { sessionId: string | null; folderId: string | null } | null;

type Dialog =
  | { kind: "folder"; id: string | null; parentId: string | null; name: string }
  | { kind: "folderStyle"; id: string }
  | { kind: "confirm"; text: string; onConfirm: () => void }
  | { kind: "settings" }
  | { kind: "about" }
  | { kind: "update"; initial?: UpdateCheck }
  | { kind: "changepw" }
  | { kind: "restore" }
  | { kind: "audit"; recordId?: string; recordName?: string }
  | { kind: "exportSessions"; folder: { id: string; name: string } | null }
  | { kind: "importSessions"; path: string; folderId: string | null; folderName: string | null }
  | { kind: "knownhosts" }
  | { kind: "credentials" }
  | null;

const SIDEBAR_KEY = "rm.sidebarWidth";
const SIDEBAR_MIN = 160;
const SIDEBAR_MAX = 480;

function loadSidebarWidth(): number {
  try {
    const v = Number(localStorage.getItem(SIDEBAR_KEY));
    if (v >= SIDEBAR_MIN && v <= SIDEBAR_MAX) return v;
  } catch {
    /* storage unavailable */
  }
  return 240;
}

function newTabId(): string {
  return crypto.randomUUID();
}

export default function MainWindow({ onNewVault, onOpenVault, locked = false, lockHolder, onDismissLockHolder }: Props) {
  const { t, i18n } = useTranslation();
  const mac = isMac();
  const testBuild = useTestBuild();
  // Mac: the toolbar makes room for the traffic lights, which fullscreen hides.
  const [fullscreen, setFullscreen] = useState(false);
  useEffect(() => {
    if (!mac) return;
    const check = () => {
      try {
        getCurrentWindow()
          .isFullscreen()
          .then(setFullscreen)
          .catch(() => {});
      } catch {
        // no window API (tests without a mock)
      }
    };
    check();
    window.addEventListener("resize", check);
    return () => window.removeEventListener("resize", check);
  }, [mac]);
  const { tree, status, lock, mutate, settings, saveSettings, saveProblem, biometricOff } = useVault();
  const tabs = useTabs();
  const searchRef = useRef<HTMLInputElement>(null);

  const [selection, setSelection] = useState<Selection>(null);
  const [menu, setMenu] = useState<{ x: number; y: number; items: MenuItem[] } | null>(null);
  const [dialog, setDialog] = useState<Dialog>(null);
  const [editing, setEditing] = useState<EditTarget>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [sidebar, setSidebarState] = useState(settings?.sidebarVisible !== false);
  // The settings may arrive after the first render (loaded at the start).
  useEffect(() => setSidebarState(settings?.sidebarVisible !== false), [settings?.sidebarVisible]);
  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const sidebarRef = useRef(sidebar);
  sidebarRef.current = sidebar;
  /** Show or hide the sidebar and remember it in the local settings. */
  const setSidebar = useCallback(
    (v: boolean | ((old: boolean) => boolean)) => {
      const next = typeof v === "function" ? v(sidebarRef.current) : v;
      if (next === sidebarRef.current) return;
      sidebarRef.current = next;
      setSidebarState(next);
      const cur = settingsRef.current;
      if (cur) void saveSettings({ ...cur, sidebarVisible: next }).catch(() => {});
    },
    [saveSettings],
  );
  const [width, setWidth] = useState(loadSidebarWidth);

  // Collapsed folders are remembered per vault in the core (this PC only).
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const saveTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => {
    setCollapsed(new Set()); // nothing of the previous vault may stay (it would be saved into the new one)
    if (locked || !status.unlocked) return;
    let live = true;
    api
      .treeCollapsed()
      .then((ids) => live && setCollapsed(new Set(ids)))
      .catch(() => {});
    return () => {
      live = false;
      // Drop, don't flush, a pending save: treeSetCollapsed acts on the core's current vault.
      clearTimeout(saveTimer.current);
    };
  }, [locked, status.unlocked, status.path]);
  const changeCollapsed = (next: Set<string>) => {
    setCollapsed(next);
    clearTimeout(saveTimer.current);
    saveTimer.current = setTimeout(() => api.treeSetCollapsed([...next]).catch(() => {}), 300);
  };

  const run = useCallback(
    async (fn: () => Promise<unknown>) => {
      try {
        await mutate(fn);
      } catch (e) {
        const code = e instanceof ApiError ? e.code : "unknown";
        // a change waiting in the core (conflict, busy, upgrade question, …): save-problem dialog
        if (!saveProblemOf(code)) setNotice(t(errorKey(code)));
      }
    },
    [mutate, t],
  );

  const session = (id: string) => tree.sessions.find((s) => s.id === id);
  const folder = (id: string) => tree.folders.find((f) => f.id === id);

  /** Where a session points now, for a tab until the core tells where it connects; a serial port is
   *  known only then. */
  const targetOf = (id: string) => {
    const s = session(id);
    return s && s.protocol !== "serial" ? addressText(s) : undefined;
  };

  /** `asFiles`: open an SSH session as a file-transfer (SFTP) tab. */
  /** Open a session as a tab here, or in a window of its own ("window"). Without `where`
   *  the session's own setting decides; the file view always opens here. */
  const connect = (sessionId: string, asFiles = false, where?: "here" | "window") => {
    const s = session(sessionId);
    if (!s) return;
    if (!asFiles && (where ?? (s.openInWindow ? "window" : "here")) === "window") {
      api
        .openTabWindow({ protocol: s.protocol, title: s.name, sessionId, target: null })
        .catch((e) => setNotice(t(errorKey(e instanceof ApiError ? e.code : "unknown"))));
      return;
    }
    const protocol = asFiles ? "sftp" : s.protocol;
    tabs.open({ id: newTabId(), sessionId, protocol, title: s.name, state: "placeholder", info: { target: targetOf(sessionId) } });
  };

  /** The ping tab of a session, always in this window; a second "Ping" brings the open one up. */
  const openPing = (sessionId: string) => {
    const s = session(sessionId);
    if (!s) return;
    const open = tabs.tabs.find((x) => x.kind === "ping" && x.sessionId === sessionId);
    if (open) {
      tabs.activate(open.id);
      return;
    }
    tabs.open({
      id: newTabId(),
      kind: "ping",
      sessionId,
      protocol: s.protocol,
      title: t("ping.tab_title", { name: s.name }),
      state: "connecting",
    });
  };

  /** A second tab for the same session or quick-connect target. */
  const duplicateTab = (tab: Tab) =>
    tab.kind === "ping" && tab.sessionId
      ? openPing(tab.sessionId)
      : tabs.open({
          id: newTabId(),
          sessionId: tab.sessionId,
          protocol: tab.protocol,
          title: tab.title,
          state: "placeholder",
          target: tab.target,
          // Not the open tab's: the session may point elsewhere since it connected.
          info: { target: tab.sessionId ? targetOf(tab.sessionId) : tab.info?.target },
        });

  /** Close all other tabs; ask first when more than one live connection would end. */
  const closeOthers = (keep: Tab) => {
    const others = tabs.tabs.filter((x) => x.id !== keep.id);
    const closeAll = () => {
      others.forEach((x) => tabs.close(x.id));
      tabs.activate(keep.id);
    };
    // A ping tab holds no connection: closing it needs no question.
    const live = others.filter((x) => x.kind !== "ping" && (x.state === "connected" || x.state === "connecting")).length;
    if (live > 1) {
      setDialog({ kind: "confirm", text: t("tabmenu.confirm_close_others", { count: live }), onConfirm: closeAll });
    } else {
      closeAll();
    }
  };

  const openTabMenu = (tab: Tab, x: number, y: number) =>
    setMenu({
      x,
      y,
      items: tabMenuItems(
        tab,
        { otherTabs: tabs.tabs.length - 1, recording: !!tab.info?.recording },
        {
          send: (cmd) => tabCommands.send(tab.id, cmd),
          duplicate: () => duplicateTab(tab),
          edit: () => tab.sessionId && setEditing({ sessionId: tab.sessionId, folderId: null }),
          close: () => tabs.close(tab.id),
          closeOthers: () => closeOthers(tab),
          openInWindow: () => {
            api
              .openTabWindow({
                protocol: tab.protocol,
                title: tab.title,
                sessionId: tab.sessionId,
                target: tab.target ?? null,
                ...(tab.kind ? { kind: tab.kind } : {}),
              })
              .then(() => tabs.close(tab.id))
              .catch((e) => setNotice(t(errorKey(e instanceof ApiError ? e.code : "unknown"))));
          },
        },
        t,
      ),
    });

  const quickConnect = (q: QuickTarget) => {
    const title = `${q.user ? q.user + "@" : ""}${q.host}`;
    tabs.open({
      id: newTabId(),
      sessionId: null,
      protocol: q.protocol,
      title,
      state: "placeholder",
      target: { host: q.host, port: q.port, user: q.user },
      info: { target: addressText({ host: q.host, port: q.port, username: q.user }) },
    });
  };

  const folderOfSelection = () =>
    selection?.kind === "folder" ? selection.id : selection ? (session(selection.id)?.folderId ?? null) : null;

  const newSession = () => setEditing({ sessionId: null, folderId: folderOfSelection() });
  const newFolder = () => setDialog({ kind: "folder", id: null, parentId: folderOfSelection(), name: "" });

  // Take the item as an argument: the tree's context menu selects the row and opens the menu in
  // the same event, so `selection` here would still be the row selected before.
  const editItem = (item: Selection) => {
    if (item?.kind === "session") setEditing({ sessionId: item.id, folderId: null });
    if (item?.kind === "folder") {
      const f = folder(item.id);
      if (f) setDialog({ kind: "folder", id: f.id, parentId: f.parentId, name: f.name });
    }
  };

  const deleteItem = (item: Selection) => {
    if (item?.kind === "session") {
      const s = session(item.id);
      if (s)
        setDialog({
          kind: "confirm",
          text: t("confirm.delete_session", { name: s.name }),
          onConfirm: () => run(() => api.sessionDelete(s.id)).then(() => setSelection(null)),
        });
    } else if (item?.kind === "folder") {
      const f = folder(item.id);
      if (f)
        setDialog({
          kind: "confirm",
          text: t("confirm.delete_folder", { name: f.name }),
          onConfirm: () => run(() => api.folderDelete(f.id)).then(() => setSelection(null)),
        });
    }
  };

  const editSelected = () => editItem(selection);
  const deleteSelected = () => deleteItem(selection);

  /** The tree shows this user's star (personal in a team vault); only that changes. */
  const toggleFavorite = (id: string) => {
    const s = session(id);
    if (s) void run(() => api.sessionSetFavorite(id, !s.favorite));
  };

  const exportBackup = async () => {
    const dest = await pickNewVaultLocation("export", `${status.name ?? "vault"}-backup.rmvault`);
    if (!dest) return;
    try {
      await api.vaultExport(dest);
      setNotice(t("export.done"));
    } catch (e) {
      setNotice(t(errorKey(e instanceof ApiError ? e.code : "unknown")));
    }
  };

  /** The core opens the file dialog; a cancelled pick opens nothing. */
  const importSessions = async (folder: { id: string; name: string } | null) => {
    const path = await pickSessionsImport();
    if (path) setDialog({ kind: "importSessions", path, folderId: folder?.id ?? null, folderName: folder?.name ?? null });
  };

  const openVault = async () => {
    const p = await pickExistingVault();
    if (p) onOpenVault(p);
  };

  const menus: MenuDef[] = [
    {
      key: "file",
      items: [
        { id: "file.new_vault", label: t("menu.new_vault"), onSelect: onNewVault },
        { id: "file.open_vault", label: t("menu.open_vault"), onSelect: openVault },
        { id: "file.export", label: t("menu.export"), onSelect: exportBackup, separatorBefore: true },
        { id: "file.change_password", label: t("menu.change_password"), onSelect: () => setDialog({ kind: "changepw" }) },
        {
          id: "file.restore",
          label: t("menu.restore_backup"),
          onSelect: () => setDialog({ kind: "restore" }),
          disabled: locked || !status.unlocked,
        },
        {
          id: "file.export_sessions",
          label: t("menu.export_sessions"),
          onSelect: () => setDialog({ kind: "exportSessions", folder: null }),
          disabled: locked || !status.unlocked,
        },
        {
          id: "file.import_sessions",
          label: t("menu.import_sessions"),
          onSelect: () => void importSessions(null),
          disabled: locked || !status.unlocked,
        },
        {
          id: "file.audit",
          label: t("menu.audit"),
          onSelect: () => setDialog({ kind: "audit" }),
          disabled: locked || !status.unlocked,
        },
        { id: "file.lock", label: t("menu.lock"), onSelect: () => lock(), shortcut: shortcutLabel("L"), separatorBefore: true },
        { id: "file.quit", label: t("menu.quit"), onSelect: () => getCurrentWindow().close(), separatorBefore: true },
      ],
    },
    {
      key: "session",
      items: [
        { id: "session.new", label: t("menu.new_session"), onSelect: newSession },
        { id: "session.new_folder", label: t("menu.new_folder"), onSelect: newFolder },
        { id: "session.edit", label: t("menu.edit"), onSelect: editSelected, disabled: !selection, separatorBefore: true },
        {
          id: "session.duplicate",
          label: t("menu.duplicate"),
          onSelect: () => selection && run(() => api.sessionDuplicate(selection.id)),
          disabled: selection?.kind !== "session",
        },
        { id: "session.delete", label: t("menu.delete"), onSelect: deleteSelected, disabled: !selection, danger: true },
      ],
    },
    {
      key: "view",
      items: [
        {
          id: "view.sidebar",
          // The Mac menu shows a check mark of its own; the HTML menu needs the prefix.
          label: `${sidebar && !mac ? "✓ " : ""}${t("menu.toggle_sidebar")}`,
          checked: sidebar,
          onSelect: () => setSidebar((v) => !v),
        },
      ],
    },
    {
      key: "tools",
      items: [
        { id: "tools.credentials", label: t("menu.credentials"), onSelect: () => setDialog({ kind: "credentials" }) },
        { id: "tools.known_hosts", label: t("menu.known_hosts"), onSelect: () => setDialog({ kind: "knownhosts" }) },
        { id: "tools.settings", label: t("menu.settings"), onSelect: () => setDialog({ kind: "settings" }), separatorBefore: true },
      ],
    },
    {
      key: "help",
      items: [
        { id: "app.updates", label: t("menu.check_updates"), onSelect: () => setDialog({ kind: "update" }) },
        { id: "app.about", label: t("menu.about"), onSelect: () => setDialog({ kind: "about" }) },
      ],
    },
  ];

  const openContextMenu = (sel: Selection, x: number, y: number) => {
    let items: MenuItem[];
    if (sel?.kind === "session") {
      const s = session(sel.id);
      items = [
        { label: t("menu.connect"), onSelect: () => connect(sel.id) },
        s?.openInWindow
          ? { label: t("menu.connect_here"), onSelect: () => connect(sel.id, false, "here") }
          : { label: t("menu.connect_new_window"), onSelect: () => connect(sel.id, false, "window") },
        ...(s?.protocol === "ssh" ? [{ label: t("files.open_files"), onSelect: () => connect(sel.id, true) }] : []),
        ...(s && s.protocol !== "serial" && !s.vncTunnel ? [{ label: t("ping.menu"), onSelect: () => openPing(sel.id) }] : []),
        { label: t("menu.edit"), onSelect: () => setEditing({ sessionId: sel.id, folderId: null }) },
        { label: t("menu.duplicate"), onSelect: () => run(() => api.sessionDuplicate(sel.id)) },
        { label: `${s?.favorite ? "★ " : "☆ "}${t("menu.favorite")}`, onSelect: () => toggleFavorite(sel.id) },
        {
          label: t("menu.history"),
          onSelect: () => setDialog({ kind: "audit", recordId: sel.id, recordName: s?.name ?? "" }),
        },
        { label: t("menu.delete"), onSelect: () => deleteItem(sel), danger: true, separatorBefore: true },
      ];
    } else if (sel?.kind === "folder") {
      items = [
        { label: t("menu.new_session"), onSelect: () => setEditing({ sessionId: null, folderId: sel.id }) },
        { label: t("menu.new_folder"), onSelect: () => setDialog({ kind: "folder", id: null, parentId: sel.id, name: "" }) },
        { label: t("menu.rename"), onSelect: () => editItem(sel), separatorBefore: true },
        { label: t("menu.folder_style"), onSelect: () => setDialog({ kind: "folderStyle", id: sel.id }) },
        {
          label: t("menu.export_folder"),
          onSelect: () => setDialog({ kind: "exportSessions", folder: { id: sel.id, name: folder(sel.id)?.name ?? "" } }),
          separatorBefore: true,
        },
        {
          label: t("menu.import_into_folder"),
          onSelect: () => void importSessions({ id: sel.id, name: folder(sel.id)?.name ?? "" }),
        },
        { label: t("menu.delete"), onSelect: () => deleteItem(sel), danger: true },
      ];
    } else {
      items = [
        { label: t("menu.new_session"), onSelect: () => setEditing({ sessionId: null, folderId: null }) },
        { label: t("menu.new_folder"), onSelect: () => setDialog({ kind: "folder", id: null, parentId: null, name: "" }) },
      ];
    }
    setMenu({ x, y, items });
  };

  // Locking closes everything that may hold secrets or act on the vault (spec 6.4).
  useEffect(() => {
    if (locked) {
      setDialog(null);
      setEditing(null);
      setMenu(null);
    }
  }, [locked]);

  // Keyboard shortcuts.
  useEffect(() => {
    if (locked) return;
    const onKey = (e: KeyboardEvent) => {
      const st = useTabs.getState();
      // Ctrl+Tab switches tabs on every platform; L/T/W use ⌘ on macOS.
      if (e.ctrlKey && !e.metaKey && e.key === "Tab") {
        if (st.tabs.length > 1) {
          e.preventDefault();
          const i = st.tabs.findIndex((x) => x.id === st.activeId);
          const n = st.tabs.length;
          st.activate(st.tabs[(i + (e.shiftKey ? n - 1 : 1)) % n].id);
        }
        return;
      }
      if (!primaryMod(e)) return;
      const k = e.key.toLowerCase();
      if (k === "b") {
        // Ctrl/⌘+Shift+B only: terminals use plain Ctrl+B (tmux prefix).
        if (!e.shiftKey || e.altKey) return;
        e.preventDefault();
        setSidebar((v) => !v);
      } else if (k === "l") {
        e.preventDefault();
        lock();
      } else if (k === "t") {
        e.preventDefault();
        setSidebar(true);
        setTimeout(() => searchRef.current?.focus());
      } else if (k === "w" && st.activeId) {
        e.preventDefault();
        st.close(st.activeId);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [lock, locked, setSidebar]);

  // Sidebar resize.
  const startResize = (e: React.MouseEvent) => {
    e.preventDefault();
    const startX = e.clientX;
    const startW = width;
    const onMove = (m: MouseEvent) => setWidth(Math.min(SIDEBAR_MAX, Math.max(SIDEBAR_MIN, startW + m.clientX - startX)));
    const onUp = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
      setWidth((w) => {
        try {
          localStorage.setItem(SIDEBAR_KEY, String(w));
        } catch {
          /* storage unavailable */
        }
        return w;
      });
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const sidebarToggleTitle = t("tree.sidebar_toggle", {
    keys: isMac() ? "⌘⇧B" : t("tree.sidebar_keys"),
  });

  const active = tabs.tabs.find((x) => x.id === tabs.activeId);
  // Questions of the active tab (host key, login), oldest first.
  const prompt = useSshPrompts((s) => (tabs.activeId ? s.byTab[tabs.activeId]?.[0] : undefined));
  // A login question for a session that uses a central entry: "save" changes the entry for
  // every session using it, and the checkbox says so.
  const sessions = useVault((s) => s.tree.sessions);
  const sharedId = sessions.find((x) => x.id === active?.sessionId)?.credentialId ?? null;
  const [sharedName, setSharedName] = useState<string | null>(null);
  useEffect(() => {
    setSharedName(null);
    if (!sharedId || prompt?.type !== "credentials") return;
    api
      .credentialsList()
      .then((l) => setSharedName(l.find((c) => c.id === sharedId)?.name ?? null))
      .catch(() => {});
  }, [sharedId, prompt?.type]);
  const sharedEntry =
    sharedId && sharedName ? { name: sharedName, count: sessions.filter((x) => x.credentialId === sharedId).length } : null;

  // macOS: the native menu bar replaces the HTML one. Only this component publishes while the
  // vault is unlocked (App publishes the locked model otherwise). It runs after every render
  // so the handlers always see the current state; the publisher skips an unchanged model.
  // Every dialog renders through the shared Modal, which counts itself (dialogs in hidden
  // tabs excluded). The save-problem dialog lives in App, so it stays an explicit term.
  const openModals = useOpenModals((s) => s.openModals);
  const modalOpen = openModals > 0 || saveProblem !== null;
  useEffect(() => {
    if (!mac || locked) return;
    const { model, handlers } = toAppMenuModel(menus, { lang: i18n.language, t, dialogOpen: modalOpen });
    publishAppMenu(model, handlers);
  });

  return (
    <div className="main-window" inert={locked || undefined}>
      {!mac && <MenuBar menus={menus} />}
      {mac && !fullscreen && (
        <MacToolbar
          sidebar={sidebar}
          onToggleSidebar={() => setSidebar((v) => !v)}
          onNewSession={newSession}
          onConnect={() => selection?.kind === "session" && connect(selection.id)}
          connectDisabled={selection?.kind !== "session"}
          onLock={() => lock()}
          testBuild={testBuild}
        />
      )}
      {!locked && lockHolder && <LockHolderNotice holder={lockHolder} onDismiss={() => onDismissLockHolder?.()} />}
      {!locked && biometricOff && (
        <div className="notice" role="status">
          <span>{t("changepw.biometric_off", { method: biometricName(biometricOff) })}</span>
          <button onClick={() => useVault.setState({ biometricOff: null })} aria-label={t("common.close")}>
            ✕
          </button>
        </div>
      )}
      {notice && (
        <div className="notice" role="status">
          <span>{notice}</span>
          <button onClick={() => setNotice(null)} aria-label={t("common.close")}>
            ✕
          </button>
        </div>
      )}
      <div className="main-top">
        <button
          className="sidebar-toggle"
          type="button"
          aria-label={sidebarToggleTitle}
          title={sidebarToggleTitle}
          aria-pressed={sidebar}
          onClick={() => setSidebar((v) => !v)}
        >
          <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3">
            <rect x="1.5" y="2.5" width="13" height="11" rx="1.5" />
            <path d="M6 2.5v11" />
            {sidebar && <path d="M2.5 4.5h2.5M2.5 6.5h2.5M2.5 8.5h2.5" strokeWidth="1" />}
          </svg>
        </button>
        <TabBar
          onTabContextMenu={openTabMenu}
          onNewTab={() => {
            setSidebar(true);
            setTimeout(() => searchRef.current?.focus());
          }}
        />
      </div>
      <div className="main-body">
        {sidebar && (
          <>
            <div style={{ width }} className="sidebar-wrap">
              <SessionTree
                searchRef={searchRef}
                selection={selection}
                onSelect={setSelection}
                collapsed={collapsed}
                onCollapsedChange={changeCollapsed}
                onConnect={connect}
                onQuickConnect={quickConnect}
                onContextMenu={openContextMenu}
                onMoveSession={(id, folderId) => run(() => api.sessionMove(id, folderId))}
                onFavorite={(id) => {
                  if (!session(id)?.favorite) void run(() => api.sessionSetFavorite(id, true));
                }}
                onMoveFolder={(id, parentId) => {
                  const f = folder(id);
                  if (f) run(() => api.folderSave(id, parentId, f.name, f.icon ?? null, f.color ?? null));
                }}
              />
            </div>
            <div className="splitter" onMouseDown={startResize} role="separator" aria-orientation="vertical" />
          </>
        )}
        <main className="tab-area">
          <div className="tab-content">
            {/* All tabs stay mounted so their connections keep running; only the active one is visible. */}
            {tabs.tabs.map((tb) => {
              const R = tb.kind === "ping" ? PingTab : tabRenderers[tb.protocol];
              return (
                <div key={tb.id} role="tabpanel" className="tab-pane" hidden={tb.id !== tabs.activeId}>
                  {/* behind the lock screen a tab's dialog is not in front either */}
                  <PaneActive.Provider value={!locked && tb.id === tabs.activeId}>
                    <R tab={tb} />
                  </PaneActive.Provider>
                </div>
              );
            })}
            {!active && <div className="empty-tabs muted">{vaultName(status.path ?? "")}</div>}
          </div>
        </main>
      </div>
      <StatusBar
        onChangePassword={() => setDialog({ kind: "changepw" })}
        onShowAudit={() => setDialog({ kind: "audit" })}
        onShowUpdate={() => setDialog({ kind: "update", initial: useUpdate.getState().available ?? undefined })}
      />

      {menu && <ContextMenu x={menu.x} y={menu.y} items={menu.items} onClose={() => setMenu(null)} />}
      {editing && (
        <SessionEditor
          target={editing}
          folders={tree.folders}
          onClose={() => setEditing(null)}
          onSaved={(id) => setSelection({ kind: "session", id })}
        />
      )}
      {dialog?.kind === "folder" && (
        <FolderDialog
          title={dialog.id ? t("folder.rename_title") : t("folder.new_title")}
          initial={dialog.name}
          initialStyle={{ icon: folder(dialog.id ?? "")?.icon ?? null, color: folder(dialog.id ?? "")?.color ?? null }}
          onSubmit={(name, icon, color) => mutate(() => api.folderSave(dialog.id, dialog.parentId, name, icon, color)).then(() => {})}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.kind === "folderStyle" && folder(dialog.id) && (
        <FolderStyleDialog
          initial={{ icon: folder(dialog.id)?.icon ?? null, color: folder(dialog.id)?.color ?? null }}
          onSubmit={(icon, color) => {
            const f = folder(dialog.id);
            if (!f) return Promise.resolve();
            return mutate(() => api.folderSave(f.id, f.parentId, f.name, icon, color)).then(() => {});
          }}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.kind === "confirm" && <ConfirmDialog text={dialog.text} onConfirm={dialog.onConfirm} onClose={() => setDialog(null)} />}
      {dialog?.kind === "settings" && <SettingsDialog onClose={() => setDialog(null)} />}
      {dialog?.kind === "about" && <AboutDialog onClose={() => setDialog(null)} />}
      {dialog?.kind === "update" && <UpdateDialog initial={dialog.initial} onClose={() => setDialog(null)} />}
      <PromptLayer tab={active} locked={locked} sharedEntry={sharedEntry} onOpenKnownHosts={() => setDialog({ kind: "knownhosts" })} />
      {dialog?.kind === "knownhosts" && <KnownHostsDialog onClose={() => setDialog(null)} />}
      {dialog?.kind === "credentials" && <CredentialsDialog onClose={() => setDialog(null)} />}
      {dialog?.kind === "audit" && (
        <AuditLogDialog recordId={dialog.recordId} recordName={dialog.recordName} onClose={() => setDialog(null)} />
      )}
      {dialog?.kind === "exportSessions" && <ExportSessionsDialog folder={dialog.folder} onClose={() => setDialog(null)} />}
      {dialog?.kind === "importSessions" && (
        <ImportDialog path={dialog.path} scopeFolderId={dialog.folderId} scopeName={dialog.folderName} onClose={() => setDialog(null)} />
      )}
      {dialog?.kind === "restore" && <RestoreBackupDialog onClose={() => setDialog(null)} />}
      {dialog?.kind === "changepw" && (
        <ChangePasswordDialog onClose={() => setDialog(null)} onDone={() => setNotice(t("changepw.done"))} />
      )}
    </div>
  );
}
