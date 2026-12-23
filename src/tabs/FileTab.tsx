import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent, type MouseEvent } from "react";
import { useTranslation } from "react-i18next";
import { Channel } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { api, ApiError } from "../api";
import { ConfirmDialog, FolderDialog } from "../dialogs/SimpleDialogs";
import { errorKey } from "../i18n";
import ContextMenu, { type MenuItem } from "../layout/ContextMenu";
import { fileDropTarget } from "../lib/fileDrop";
import { isInputMethodKey } from "../lib/inputMethod";
import { useSshPrompts } from "../stores/sshPrompts";
import { useTabs, type Tab } from "../stores/tabs";
import { useTransfers } from "../stores/transfers";
import { useVault } from "../stores/vault";
import type { Entry, SshEvent, TransferEvent } from "../types";
import { useTargetConfirm } from "./useTargetConfirm";
import FileList from "./files/FileList";
import { joinPath, parentPath } from "./files/path";
import { isDirLike, sortEntries, type SortDir, type SortKey } from "./files/sort";
import TransferList from "./files/TransferList";
import { useTabCommand } from "../stores/tabCommands";

type Dialog = { kind: "mkdir" } | { kind: "rename"; name: string } | { kind: "delete"; names: string[] } | null;

interface DropPayload {
  dropId: number;
  x: number;
  y: number;
}

/** SFTP/SCP file browser of one tab. Stays mounted while the tab exists. */
export default function FileTab({ tab }: { tab: Tab }) {
  const { t, i18n } = useTranslation();
  const update = useTabs((s) => s.update);
  const unlocked = useVault((s) => s.status.unlocked);
  const [path, setPath] = useState<string | null>(null);
  const pathRef = useRef<string | null>(null);
  const listSeq = useRef(0);
  const [pathInput, setPathInput] = useState("");
  const [entries, setEntries] = useState<Entry[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const anchor = useRef<number | null>(null);
  const [sort, setSort] = useState<{ key: SortKey; dir: SortDir }>({ key: "name", dir: "asc" });
  const [dialog, setDialog] = useState<Dialog>(null);
  const [menu, setMenu] = useState<{ x: number; y: number; items: MenuItem[] } | null>(null);
  const [dropHover, setDropHover] = useState(false);
  /** Upload transfer id → remote folder, to refresh the listing when it is done. */
  const uploads = useRef(new Map<number, string>());

  const sorted = useMemo(() => sortEntries(entries, sort.key, sort.dir, i18n.language), [entries, sort, i18n.language]);
  const connected = tab.state === "connected";

  const report = (e: unknown) => setError(e instanceof ApiError ? e.code : "unknown");

  const list = useCallback(
    async (p: string) => {
      // Only the newest request may update the view (fast double-clicks, Home while loading).
      const mine = ++listSeq.current;
      setLoading(true);
      try {
        const l = await api.filesList(tab.id, p);
        if (mine !== listSeq.current) return;
        pathRef.current = l.path;
        setPath(l.path);
        setPathInput(l.path);
        setEntries(l.entries);
        setSelected(new Set());
        anchor.current = null;
        setError(null);
      } catch (e) {
        if (mine !== listSeq.current) return;
        report(e);
        setPathInput(pathRef.current ?? "");
      } finally {
        if (mine === listSeq.current) setLoading(false);
      }
    },
    [tab.id],
  );

  const endedByUser = useRef(false);

  /** M5: a stored secret never goes to an unconfirmed target without asking. */
  const startRef = useRef<() => void>(() => {});
  const confirm = useTargetConfirm(tab.sessionId, () => startRef.current());

  const connect = useCallback(() => {
    endedByUser.current = false;
    setFailure(null);
    const events = new Channel<SshEvent>();
    const transfers = new Channel<TransferEvent>();
    transfers.onmessage = (e) => {
      if (e.type === "conflict") {
        const { promptId, id, name, isDir } = e;
        useSshPrompts.getState().push(tab.id, { type: "transferConflict", promptId, id, name, isDir });
        return;
      }
      useTransfers.getState().apply(tab.id, e);
      if (e.type === "finished" || e.type === "failed" || e.type === "cancelled") {
        const dir = uploads.current.get(e.id);
        uploads.current.delete(e.id);
        if (dir !== undefined && dir === pathRef.current) void list(dir);
      }
    };
    const prompts = useSshPrompts.getState();
    events.onmessage = (e) => {
      switch (e.type) {
        case "connecting":
          update(tab.id, { state: "connecting", info: { message: undefined } });
          break;
        case "credentials":
          prompts.push(tab.id, e);
          break;
        case "hostKeyChanged":
          prompts.push(tab.id, e);
          update(tab.id, { state: "disconnected" });
          setFailure("ssh.host_key_changed");
          break;
        case "connected":
          update(tab.id, { state: "connected", info: { legacy: e.legacy, mode: e.mode } });
          void list(pathRef.current ?? "");
          break;
        case "closed": {
          useSshPrompts.getState().clearTab(tab.id);
          const message = endedByUser.current
            ? t("tabmenu.ended")
            : e.reason === "network"
              ? t("terminal.network_lost", { message: e.message ?? "" })
              : t("terminal.closed_by_server");
          update(tab.id, { state: "disconnected", info: { message } });
          break;
        }
        case "error":
          useSshPrompts.getState().clearTab(tab.id);
          update(tab.id, { state: "disconnected" });
          setFailure(e.code);
          break;
      }
    };
    api
      .filesConnect({
        tabId: tab.id,
        sessionId: tab.sessionId,
        quick: tab.target ? { host: tab.target.host, port: tab.target.port, user: tab.target.user ?? null } : null,
        events,
        transfers,
        withoutStoredSecret: confirm.withoutStored.current || undefined,
      })
      .catch((err) => {
        update(tab.id, { state: "disconnected" });
        setFailure(err instanceof ApiError ? err.code : "unknown");
        confirm.handle(err);
      });
    // `confirm` is a new object on every render; the two members it uses are stable.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab.id, tab.sessionId, tab.target, update, list, t, confirm.handle, confirm.withoutStored]);
  startRef.current = connect;

  useEffect(() => {
    connect();
    return () => {
      api.filesClose(tab.id).catch(() => {});
      useSshPrompts.getState().clearTab(tab.id);
      useTransfers.getState().clearTab(tab.id);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Files dropped from Explorer: the core holds the paths, we only pick the folder. Without a
  // target the listener would also hear the drops of other windows.
  useEffect(() => {
    const mine = (p: { x: number; y: number }) => {
      const target = fileDropTarget(p.x, p.y);
      return target?.tabId === tab.id ? target : null;
    };
    const here = { target: getCurrentWindow().label };
    const subs = [
      listen<DropPayload>(
        "files-dropped",
        (ev) => {
          setDropHover(false);
          const target = mine(ev.payload);
          if (!target) return;
          api
            .filesUploadDrop(tab.id, ev.payload.dropId, target.dir)
            .then((id) => uploads.current.set(id, target.dir))
            .catch(report);
        },
        here,
      ),
      listen<{ x: number; y: number }>("files-drag-over", (ev) => setDropHover(mine(ev.payload) !== null), here),
      listen("files-drag-leave", () => setDropHover(false), here),
    ];
    return () => {
      subs.forEach((s) => s.then((unlisten) => unlisten()).catch(() => {}));
    };
  }, [tab.id]);

  const pathOf = (name: string) => joinPath(path ?? "/", name);
  const refresh = () => path !== null && void list(path);

  const open = (e: Entry) => {
    if (isDirLike(e)) void list(pathOf(e.name));
    else download([e.name]);
  };
  const download = (names: string[]) => {
    if (names.length) api.filesDownload(tab.id, names.map(pathOf)).catch(report);
  };
  const upload = (folders: boolean) => {
    if (path === null) return;
    const dir = path;
    api
      .filesUploadPick(tab.id, dir, folders)
      .then((id) => {
        if (id !== null) uploads.current.set(id, dir);
      })
      .catch(report);
  };
  const selectedNames = () => sorted.filter((e) => selected.has(e.name)).map((e) => e.name);

  const onRowClick = (i: number, e: MouseEvent) => {
    const name = sorted[i].name;
    if (e.shiftKey && anchor.current !== null) {
      const [a, b] = [Math.min(anchor.current, i), Math.max(anchor.current, i)];
      setSelected(new Set(sorted.slice(a, b + 1).map((x) => x.name)));
      return;
    }
    if (e.ctrlKey || e.metaKey) {
      setSelected((s) => {
        const n = new Set(s);
        if (n.has(name)) n.delete(name);
        else n.add(name);
        return n;
      });
    } else {
      setSelected(new Set([name]));
    }
    anchor.current = i;
  };

  const onKeyDown = (e: KeyboardEvent) => {
    const names = selectedNames();
    switch (e.key) {
      case "Enter": {
        const one = names.length === 1 ? sorted.find((x) => x.name === names[0]) : undefined;
        if (one) open(one);
        break;
      }
      case "Backspace":
        if (path) void list(parentPath(path));
        break;
      case "Delete":
        if (names.length) setDialog({ kind: "delete", names });
        break;
      case "F2":
        if (names.length === 1) setDialog({ kind: "rename", name: names[0] });
        break;
      case "F5":
        refresh();
        break;
      case "a":
      case "A":
        if (!(e.ctrlKey || e.metaKey)) return;
        setSelected(new Set(sorted.map((x) => x.name)));
        break;
      default:
        return;
    }
    e.preventDefault();
  };

  const openMenu = (entry: Entry | null, x: number, y: number) => {
    let names = selectedNames();
    if (entry && !selected.has(entry.name)) {
      setSelected(new Set([entry.name]));
      names = [entry.name];
    }
    const items: MenuItem[] = [];
    if (entry) {
      const one = names.length === 1 ? entry : null;
      if (one && isDirLike(one)) items.push({ label: t("files.open"), onSelect: () => open(one) });
      items.push({ label: t("files.download"), onSelect: () => download(names) });
      items.push({
        label: t("files.rename"),
        onSelect: () => setDialog({ kind: "rename", name: entry.name }),
        disabled: names.length !== 1,
      });
      items.push({
        label: t("files.copy_path"),
        onSelect: () => navigator.clipboard.writeText(names.map(pathOf).join("\n")).catch(() => {}),
      });
      items.push({ label: t("files.delete"), onSelect: () => setDialog({ kind: "delete", names }), danger: true, separatorBefore: true });
    } else {
      items.push({ label: t("files.new_folder"), onSelect: () => setDialog({ kind: "mkdir" }) });
      items.push({ label: t("files.upload_files"), onSelect: () => upload(false) });
      items.push({ label: t("files.upload_folder"), onSelect: () => upload(true) });
      items.push({ label: t("files.refresh"), onSelect: refresh, separatorBefore: true });
    }
    setMenu({ x, y, items });
  };

  const onSort = (key: SortKey) => setSort((s) => (s.key === key ? { key, dir: s.dir === "asc" ? "desc" : "asc" } : { key, dir: "asc" }));

  useTabCommand(tab.id, (cmd) => {
    if (cmd === "disconnect") {
      endedByUser.current = true;
      api.filesClose(tab.id).catch(() => {});
      useSshPrompts.getState().clearTab(tab.id);
      update(tab.id, { state: "disconnected", info: { message: t("tabmenu.ended") } });
    } else if (cmd === "reconnect" && tab.state === "disconnected") {
      connect();
    }
  });

  return (
    <div
      className={`file-tab${dropHover ? " drop-hover" : ""}`}
      data-file-drop-tab={tab.id}
      data-file-drop-dir={connected && path !== null ? path : undefined}
    >
      <div className="file-toolbar">
        <button
          aria-label={t("files.up")}
          title={t("files.up")}
          disabled={!connected || !path || path === "/"}
          onClick={() => path && void list(parentPath(path))}
        >
          ↑
        </button>
        <button aria-label={t("files.refresh")} title={t("files.refresh")} disabled={!connected} onClick={refresh}>
          ⟳
        </button>
        <button aria-label={t("files.home")} title={t("files.home")} disabled={!connected} onClick={() => void list("")}>
          ⌂
        </button>
        <input
          className="file-path mono"
          aria-label={t("files.path")}
          value={pathInput}
          disabled={!connected}
          spellCheck={false}
          onChange={(e) => setPathInput(e.target.value)}
          onKeyDown={(e) => {
            if (isInputMethodKey(e.nativeEvent)) return;
            if (e.key === "Enter" && pathInput.trim()) void list(pathInput.trim());
            if (e.key === "Escape") setPathInput(path ?? "");
          }}
        />
        <button disabled={!connected} onClick={() => setDialog({ kind: "mkdir" })}>
          {t("files.new_folder")}
        </button>
        <button disabled={!connected} onClick={() => upload(false)}>
          {t("files.upload_files")}
        </button>
        <button disabled={!connected} onClick={() => upload(true)}>
          {t("files.upload_folder")}
        </button>
      </div>
      {tab.info?.mode === "scp" && connected && <div className="notice">{t("files.scp_mode")}</div>}
      {error && (
        <div className="notice warn" role="alert">
          <span>{t(errorKey(error))}</span>
          <button aria-label={t("common.close")} onClick={() => setError(null)}>
            ✕
          </button>
        </div>
      )}
      <FileList
        entries={sorted}
        selected={selected}
        sort={sort}
        onSort={onSort}
        onRowClick={onRowClick}
        onOpen={open}
        onContextMenu={(e, x, y) => connected && openMenu(e, x, y)}
        onKeyDown={onKeyDown}
      />
      {connected && !loading && path !== null && entries.length === 0 && <p className="muted file-empty">{t("files.empty")}</p>}
      {dropHover && path !== null && <div className="file-drop-hint">{t("files.drop_here", { folder: path })}</div>}
      <TransferList tabId={tab.id} />
      {tab.state === "disconnected" && (
        <div className="terminal-overlay">
          <p>{failure ? t(errorKey(failure)) : (tab.info?.message ?? t("terminal.disconnected"))}</p>
          {unlocked ? (
            <button className="primary" onClick={connect}>
              {t("terminal.reconnect")}
            </button>
          ) : (
            <p className="muted">{t("terminal.unlock_to_reconnect")}</p>
          )}
        </div>
      )}
      {tab.state === "connecting" && <div className="terminal-connecting muted">{t("terminal.connecting")}</div>}
      {confirm.dialog}
      {menu && <ContextMenu x={menu.x} y={menu.y} items={menu.items} onClose={() => setMenu(null)} />}
      {dialog?.kind === "mkdir" && path !== null && (
        <FolderDialog
          title={t("files.new_folder_title")}
          initial=""
          onSubmit={async (name) => {
            await api.filesMkdir(tab.id, path, name);
            refresh();
          }}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.kind === "rename" && path !== null && (
        <FolderDialog
          title={t("files.rename_title")}
          initial={dialog.name}
          onSubmit={async (to) => {
            if (to !== dialog.name) await api.filesRename(tab.id, path, dialog.name, to);
            refresh();
          }}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.kind === "delete" && (
        <ConfirmDialog
          text={t("files.delete_confirm", { count: dialog.names.length })}
          onConfirm={() => {
            api.filesDelete(tab.id, dialog.names.map(pathOf)).catch(report).finally(refresh);
          }}
          onClose={() => setDialog(null)}
        />
      )}
    </div>
  );
}
