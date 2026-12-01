import { useMemo, useRef, useState, type KeyboardEvent } from "react";
import { useTranslation } from "react-i18next";
import { usePointerDrag } from "../lib/pointerDrag";
import { FolderIcon } from "../components/FolderIcon";
import { filterTree } from "../lib/treeFilter";
import { parseQuickConnect, type QuickTarget } from "../lib/quickConnect";
import { useVault } from "../stores/vault";
import { PROTOCOL_BADGE, type FolderDto, type SessionSummary } from "../types";

export type Selection = { kind: "session" | "folder"; id: string } | null;

interface Props {
  searchRef: React.RefObject<HTMLInputElement | null>;
  selection: Selection;
  onSelect: (s: Selection) => void;
  onConnect: (sessionId: string) => void;
  onQuickConnect: (target: QuickTarget) => void;
  onContextMenu: (s: Selection, x: number, y: number) => void;
  onMoveSession: (sessionId: string, folderId: string | null) => void;
  onMoveFolder: (folderId: string, parentId: string | null) => void;
  /** Folders (and the favorites group) that are collapsed; owned by the main window. */
  collapsed: Set<string>;
  onCollapsedChange: (next: Set<string>) => void;
}

/** Fixed id of the favorites group in the collapsed set. */
export const FAVORITES_ID = "__favorites__";

type DragItem = { kind: "session" | "folder"; id: string };

/** `data-drop` of a tree drop target → folder id (`null` = top level, `undefined` = not ours). */
function folderOfDrop(target: HTMLElement): string | null | undefined {
  const d = target.dataset.drop;
  if (d === "root") return null;
  if (d?.startsWith("folder:")) return d.slice("folder:".length);
  return undefined;
}

const byName = <T extends { name: string }>(a: T, b: T) =>
  a.name.localeCompare(b.name, undefined, { sensitivity: "base", numeric: true });

export default function SessionTree(props: Props) {
  const { t } = useTranslation();
  const tree = useVault((s) => s.tree);
  const [query, setQuery] = useState("");
  const { collapsed } = props;
  const [dropTarget, setDropTarget] = useState<string | null>(null);
  const listRef = useRef<HTMLDivElement>(null);

  const visible = useMemo(() => filterTree(tree, query), [tree, query]);
  const filtering = query.trim().length > 0;

  const { foldersByParent, sessionsByFolder } = useMemo(() => {
    const fp = new Map<string | null, FolderDto[]>();
    const sf = new Map<string | null, SessionSummary[]>();
    for (const f of tree.folders) fp.set(f.parentId, [...(fp.get(f.parentId) ?? []), f]);
    for (const s of tree.sessions) sf.set(s.folderId, [...(sf.get(s.folderId) ?? []), s]);
    fp.forEach((v) => v.sort(byName));
    sf.forEach((v) => v.sort(byName));
    return { foldersByParent: fp, sessionsByFolder: sf };
  }, [tree]);

  const onSearchKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Escape") setQuery("");
    if (e.key !== "Enter") return;
    const hits = tree.sessions.filter((s) => visible.sessionIds.has(s.id));
    if (filtering && hits.length === 1) {
      props.onConnect(hits[0].id);
      return;
    }
    const target = parseQuickConnect(query);
    if (target) props.onQuickConnect(target);
  };

  const toggle = (id: string) => {
    const n = new Set(collapsed);
    if (n.has(id)) n.delete(id);
    else n.add(id);
    props.onCollapsedChange(n);
  };

  const dragItem = usePointerDrag<DragItem>({
    onDrop: ({ kind, id }, target) => {
      const folderId = folderOfDrop(target);
      if (folderId === undefined) return;
      if (kind === "session") props.onMoveSession(id, folderId);
      else if (id !== folderId) props.onMoveFolder(id, folderId);
    },
    onOver: (target) => {
      const f = target ? folderOfDrop(target) : undefined;
      setDropTarget(f === undefined ? null : (f ?? "__root"));
    },
  });

  const isSelected = (kind: "session" | "folder", id: string) =>
    props.selection?.kind === kind && props.selection.id === id;

  const sessionRow = (s: SessionSummary, key: string, paddingLeft: number, draggable = true) => (
    <div
      key={key}
      role="treeitem"
      aria-selected={isSelected("session", s.id)}
      className={`tree-row session${isSelected("session", s.id) ? " selected" : ""}`}
      style={{ paddingLeft }}
      title={`${s.username ? s.username + "@" : ""}${s.host}:${s.port}`}
      {...(draggable ? dragItem({ kind: "session", id: s.id }) : {})}
      onClick={() => props.onSelect({ kind: "session", id: s.id })}
      onDoubleClick={() => props.onConnect(s.id)}
      onContextMenu={(e) => {
        e.preventDefault();
        props.onSelect({ kind: "session", id: s.id });
        props.onContextMenu({ kind: "session", id: s.id }, e.clientX, e.clientY);
      }}
    >
      <span className={`badge ${s.protocol}`}>{PROTOCOL_BADGE[s.protocol]}</span>
      <span className="tree-label">{s.name}</span>
      {s.favorite && <span className="star">★</span>}
    </div>
  );

  const renderFavorites = (): React.ReactNode[] => {
    const favs = tree.sessions.filter((s) => visible.favoriteIds.has(s.id)).sort(byName);
    if (favs.length === 0) return [];
    const open = filtering || !collapsed.has(FAVORITES_ID);
    const group = (
      <div
        key="favorites"
        role="treeitem"
        aria-expanded={open}
        className="tree-row folder favorites"
        style={{ paddingLeft: 6 }}
        onDoubleClick={() => toggle(FAVORITES_ID)}
      >
        <button
          className="twisty"
          tabIndex={-1}
          onClick={(e) => {
            e.stopPropagation();
            toggle(FAVORITES_ID);
          }}
        >
          {open ? "▾" : "▸"}
        </button>
        <span className="tree-label">★ {t("tree.favorites")}</span>
      </div>
    );
    return [group, ...(open ? favs.map((s) => sessionRow(s, `fs-${s.id}`, 20, false)) : [])];
  };

  const renderLevel = (parentId: string | null, depth: number): React.ReactNode[] => {
    const out: React.ReactNode[] = [];
    for (const f of foldersByParent.get(parentId) ?? []) {
      if (!visible.folderIds.has(f.id)) continue;
      const open = filtering || !collapsed.has(f.id);
      out.push(
        <div
          key={`f-${f.id}`}
          role="treeitem"
          aria-expanded={open}
          aria-selected={isSelected("folder", f.id)}
          className={`tree-row folder${isSelected("folder", f.id) ? " selected" : ""}${dropTarget === f.id ? " drop" : ""}`}
          style={{ paddingLeft: 6 + depth * 14 }}
          data-drop={`folder:${f.id}`}
          {...dragItem({ kind: "folder", id: f.id })}
          onClick={() => props.onSelect({ kind: "folder", id: f.id })}
          onDoubleClick={() => toggle(f.id)}
          onContextMenu={(e) => {
            e.preventDefault();
            props.onSelect({ kind: "folder", id: f.id });
            props.onContextMenu({ kind: "folder", id: f.id }, e.clientX, e.clientY);
          }}
        >
          <button
            className="twisty"
            tabIndex={-1}
            onClick={(e) => {
              e.stopPropagation();
              toggle(f.id);
            }}
          >
            {open ? "▾" : "▸"}
          </button>
          <FolderIcon icon={f.icon} />
          <span className="tree-label">{f.name}</span>
        </div>,
      );
      if (open) out.push(...renderLevel(f.id, depth + 1));
    }
    for (const s of sessionsByFolder.get(parentId) ?? []) {
      if (!visible.sessionIds.has(s.id)) continue;
      out.push(sessionRow(s, `s-${s.id}`, 20 + depth * 14));
    }
    return out;
  };

  const rows = [...renderFavorites(), ...renderLevel(null, 0)];
  const quick = filtering && visible.sessionIds.size === 0 ? parseQuickConnect(query) : null;

  return (
    <aside className="sidebar">
      <input
        ref={props.searchRef}
        className="search"
        type="search"
        placeholder={t("tree.search_placeholder")}
        aria-label={t("tree.search_placeholder")}
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        onKeyDown={onSearchKey}
        spellCheck={false}
      />
      <div
        ref={listRef}
        className={`tree${dropTarget === "__root" ? " drop" : ""}`}
        role="tree"
        data-drop="root"
        onClick={(e) => e.target === listRef.current && props.onSelect(null)}
        onContextMenu={(e) => {
          if (e.target === listRef.current) {
            e.preventDefault();
            props.onSelect(null);
            props.onContextMenu(null, e.clientX, e.clientY);
          }
        }}
      >
        {rows}
        {tree.sessions.length === 0 && tree.folders.length === 0 && <p className="muted hint">{t("tree.empty")}</p>}
        {quick && <p className="muted hint">{t("tree.no_results", { query: query.trim() })}</p>}
      </div>
    </aside>
  );
}
