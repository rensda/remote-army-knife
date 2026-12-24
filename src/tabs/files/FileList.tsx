import { useEffect, useRef, useState, type KeyboardEvent, type MouseEvent } from "react";
import { useTranslation } from "react-i18next";
import { visibleText } from "../../lib/dialogText";
import type { Entry } from "../../types";
import { formatDate, formatMode, formatSize } from "./format";
import { isDirLike, type SortDir, type SortKey } from "./sort";

export const ROW_HEIGHT = 24;
const BUFFER = 10;
/** Used before layout is known (and in tests, where nothing has a size). */
const FALLBACK_HEIGHT = 600;

interface Props {
  entries: Entry[];
  selected: Set<string>;
  sort: { key: SortKey; dir: SortDir };
  onSort: (key: SortKey) => void;
  onRowClick: (index: number, e: MouseEvent) => void;
  onOpen: (e: Entry) => void;
  onContextMenu: (entry: Entry | null, x: number, y: number) => void;
  onKeyDown: (e: KeyboardEvent) => void;
}

function icon(e: Entry): string {
  if (e.kind === "dir") return "📁";
  if (e.kind === "symlink") return e.linkTargetKind === "dir" ? "📁↪" : "↪";
  return "📄";
}

/** Server directory listing; only the visible rows are in the DOM. */
export default function FileList(props: Props) {
  const { t, i18n } = useTranslation();
  const lang = i18n.language;
  const [scrollTop, setScrollTop] = useState(0);
  const [height, setHeight] = useState(0);
  const bodyRef = useRef<HTMLDivElement>(null);
  // Re-measure when the tab is resized (window enlarged, sidebar moved, tab shown).
  useEffect(() => {
    const el = bodyRef.current;
    if (!el) return;
    setHeight(el.clientHeight);
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => setHeight(el.clientHeight));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const n = props.entries.length;
  const viewport = height > 0 ? height : FALLBACK_HEIGHT;
  const first = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - BUFFER);
  const last = Math.min(n, Math.ceil((scrollTop + viewport) / ROW_HEIGHT) + BUFFER);

  const header = (key: SortKey, label: string) => (
    <button
      role="columnheader"
      className={`col-${key}`}
      aria-sort={props.sort.key === key ? (props.sort.dir === "asc" ? "ascending" : "descending") : "none"}
      onClick={() => props.onSort(key)}
    >
      {label}
      {props.sort.key === key ? (props.sort.dir === "asc" ? " ▲" : " ▼") : ""}
    </button>
  );

  return (
    <div className="file-list" role="grid" tabIndex={0} aria-rowcount={n + 1} onKeyDown={props.onKeyDown}>
      <div className="file-row file-header" role="row">
        {header("name", t("files.col_name"))}
        {header("size", t("files.col_size"))}
        {header("modified", t("files.col_modified"))}
        <span role="columnheader" className="col-rights">
          {t("files.col_rights")}
        </span>
      </div>
      <div
        className="file-body"
        ref={bodyRef}
        onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
        onContextMenu={(e) => {
          if (e.target === e.currentTarget || (e.target as HTMLElement).classList.contains("file-spacer")) {
            e.preventDefault();
            props.onContextMenu(null, e.clientX, e.clientY);
          }
        }}
      >
        <div className="file-spacer" style={{ height: n * ROW_HEIGHT }}>
          {props.entries.slice(first, last).map((e, k) => {
            const i = first + k;
            const sel = props.selected.has(e.name);
            return (
              <div
                key={e.name}
                role="row"
                aria-rowindex={i + 2}
                aria-selected={sel}
                className={`file-row${sel ? " selected" : ""}`}
                style={{ top: i * ROW_HEIGHT }}
                onClick={(ev) => props.onRowClick(i, ev)}
                onDoubleClick={() => props.onOpen(e)}
                onContextMenu={(ev) => {
                  ev.preventDefault();
                  props.onContextMenu(e, ev.clientX, ev.clientY);
                }}
              >
                <span role="gridcell" className="col-name" title={visibleText(e.name)}>
                  <span aria-hidden="true" className="file-icon">
                    {icon(e)}
                  </span>
                  <span className="file-name">{visibleText(e.name)}</span>
                </span>
                <span role="gridcell" className="col-size">
                  {isDirLike(e) ? "" : formatSize(e.size, lang)}
                </span>
                <span role="gridcell" className="col-modified">
                  {formatDate(e.modified, lang)}
                </span>
                <span role="gridcell" className="col-rights mono">
                  {formatMode(e.mode, e.kind)}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
