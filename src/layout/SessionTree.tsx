import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { useTranslation } from "react-i18next";
import { isInputMethodKey } from "../lib/inputMethod";
import { usePointerDrag } from "../lib/pointerDrag";
import { addressText } from "../lib/dialogText";
import { filterTree } from "../lib/treeFilter";
import { parseQuickConnect, type QuickTarget } from "../lib/quickConnect";
import { useVault } from "../stores/vault";
import { FolderIcon } from "../lib/folderIcons";
import { PROTOCOL_BADGE, serialLabel, type FolderDto, type SessionSummary } from "../types";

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
  /** Ids of the collapsed folders; owned by the parent, which remembers them per vault. */
  collapsed: ReadonlySet<string>;
  onCollapsedChange: (next: Set<string>) => void;
  /** A session was dropped on the Favorites folder: mark it favourite. */
  onFavorite?: (sessionId: string) => void;
}

type DragItem = { kind: "session" | "folder"; id: string; fromFavorites?: boolean };

/** Key of the virtual Favorites folder (never a vault id). */
const FAVORITES = "__favorites";

function StarIcon() {
  return (
    <svg className="folder-icon fav-icon" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" fill="currentColor">
      <path d="M8 1.5l2 4.3 4.5.5-3.3 3.1.9 4.6L8 11.7 3.9 14l.9-4.6L1.5 6.3l4.5-.5z" />
    </svg>
  );
}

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
  const settings = useVault((s) => s.settings);
  const saveSettings = useVault((s) => s.saveSettings);
  const { collapsed } = props;
  const [favCollapsed, setFavCollapsed] = useState(settings?.favoritesCollapsed ?? false);
  useEffect(() => setFavCollapsed(settings?.favoritesCollapsed ?? false), [settings?.favoritesCollapsed]);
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
    if (isInputMethodKey(e.nativeEvent)) return;
    if (e.key === "Escape") setQuery("");
    if (e.key !== "Enter" || e.repeat) return; // held down: one connection, not one per repeat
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

  const toggleFavorites = () => {
    const next = !favCollapsed;
    setFavCollapsed(next);
    if (settings) void saveSettings({ ...settings, favoritesCollapsed: next }).catch(() => {});
  };

  const dragItem = usePointerDrag<DragItem>({
    onDrop: ({ kind, id, fromFavorites }, target) => {
      // The Favorites folder is virtual: a drop on it marks a session, a drag out of it moves nothing.
      if (target.dataset.drop === "favorites") {
        if (kind === "session" && !fromFavorites) props.onFavorite?.(id);
        return;
      }
      if (fromFavorites) return;
      const folderId = folderOfDrop(target);
      if (folderId === undefined) return;
      if (kind === "session") props.onMoveSession(id, folderId);
      else if (id !== folderId) props.onMoveFolder(id, folderId);
    },
    onOver: (target) => {
      const f = target ? folderOfDrop(target) : undefined;
      setDropTarget(target?.dataset.drop === "favorites" ? FAVORITES : f === undefined ? null : (f ?? "__root"));
    },
  });

  const isSelected = (kind: "session" | "folder", id: string) => props.selection?.kind === kind && props.selection.id === id;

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
          <FolderIcon icon={f.icon} color={f.color} />
          <span className="tree-label">{f.name}</span>
        </div>,
      );
      if (open) out.push(...renderLevel(f.id, depth + 1));
    }
    for (const s of sessionsByFolder.get(parentId) ?? []) {
      if (!visible.sessionIds.has(s.id)) continue;
      out.push(sessionRow(s, depth, false));
    }
    return out;
  };

  const sessionRow = (s: SessionSummary, depth: number, fromFavorites: boolean) => (
    <div
      key={`${fromFavorites ? "fs" : "s"}-${s.id}`}
      role="treeitem"
      aria-selected={isSelected("session", s.id)}
      className={`tree-row session${isSelected("session", s.id) ? " selected" : ""}`}
      style={{ paddingLeft: 20 + depth * 14 }}
      title={s.protocol === "serial" ? serialLabel(s.serial) : addressText(s)}
      {...dragItem({ kind: "session", id: s.id, fromFavorites })}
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

  // The virtual Favorites folder: only with at least one (matching) favourite, always on top.
  const favorites = tree.sessions.filter((s) => s.favorite && visible.sessionIds.has(s.id)).sort(byName);
  const favOpen = filtering || !favCollapsed;
  const favRows: React.ReactNode[] =
    favorites.length === 0
      ? []
      : [
          <div
            key={FAVORITES}
            role="treeitem"
            aria-expanded={favOpen}
            className={`tree-row folder${dropTarget === FAVORITES ? " drop" : ""}`}
            data-drop="favorites"
            onDoubleClick={toggleFavorites}
            onContextMenu={(e) => e.preventDefault()}
          >
            <button
              className="twisty"
              tabIndex={-1}
              onClick={(e) => {
                e.stopPropagation();
                toggleFavorites();
              }}
            >
              {favOpen ? "▾" : "▸"}
            </button>
            <StarIcon />
            <span className="tree-label">{t("tree.favorites")}</span>
          </div>,
          ...(favOpen ? favorites.map((s) => sessionRow(s, 1, true)) : []),
        ];

  const rows = [...favRows, ...renderLevel(null, 0)];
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
        tabIndex={-1}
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
