import { useTranslation } from "react-i18next";
import { usePointerDrag } from "../lib/pointerDrag";
import { useSshPrompts } from "../stores/sshPrompts";
import { useTabs, type Tab } from "../stores/tabs";
import { PROTOCOL_BADGE } from "../types";

interface Props {
  /** Without it there is no "+" (a tab window shows only its own tab). */
  onNewTab?: () => void;
  /** Right click on a tab (screen coordinates). */
  onTabContextMenu?: (tab: Tab, x: number, y: number) => void;
}

export default function TabBar({ onNewTab, onTabContextMenu }: Props) {
  const { t } = useTranslation();
  const { tabs, activeId, activate, close, move } = useTabs();
  const dragTab = usePointerDrag<number>({
    onDrop: (from, target) => {
      const to = Number(target.dataset.drop?.replace(/^tab:/, ""));
      if (Number.isInteger(to)) move(from, to);
    },
  });
  const byTab = useSshPrompts((s) => s.byTab);
  const waiting: Record<string, boolean> = Object.fromEntries(
    Object.entries(byTab).map(([id, list]) => [id, list.length > 0]),
  );

  return (
    <div className="tabbar" role="tablist">
      {tabs.map((tab, i) => (
        <div
          key={tab.id}
          role="tab"
          aria-selected={tab.id === activeId}
          tabIndex={tab.id === activeId ? 0 : -1}
          className={`tab${tab.id === activeId ? " active" : ""}`}
          title={tab.title}
          data-drop={`tab:${i}`}
          {...dragTab(i)}
          onMouseDown={(e) => {
            if (e.button === 1) {
              e.preventDefault();
              close(tab.id);
            }
          }}
          onClick={() => activate(tab.id)}
          onContextMenu={(e) => {
            e.preventDefault();
            onTabContextMenu?.(tab, e.clientX, e.clientY);
          }}
        >
          {waiting[tab.id] ? (
            <span className="tab-question" title="?">❓</span>
          ) : (
            tab.state !== "placeholder" && <span className={`tab-dot ${tab.state}`} aria-hidden="true" />
          )}
          <span className={`badge ${tab.protocol}`}>{PROTOCOL_BADGE[tab.protocol]}</span>
          <span className="tab-title">{tab.title}</span>
          {tab.info?.recording && (
            <span className="rec-dot" title={t("recording.active")}>
              ●
            </span>
          )}
          {tab.info?.legacy && <span className="warn-text" title="⚠">⚠</span>}
          {tab.protocol === "telnet" && (
            <span className="warn-text" title={t("telnet.unencrypted")}>
              ⚠
            </span>
          )}
          <button
            className="tab-close"
            aria-label={t("tabs.close")}
            onClick={(e) => {
              e.stopPropagation();
              close(tab.id);
            }}
          >
            ✕
          </button>
        </div>
      ))}
      {onNewTab && (
        <button className="tab-new" onClick={onNewTab} aria-label={t("tabs.new")} title={t("tabs.new")}>
          ＋
        </button>
      )}
    </div>
  );
}
