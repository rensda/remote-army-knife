import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useSshPrompts } from "../stores/sshPrompts";
import { useTabs } from "../stores/tabs";
import { PROTOCOL_BADGE } from "../types";

export default function TabBar({ onNewTab }: { onNewTab: () => void }) {
  const { t } = useTranslation();
  const { tabs, activeId, activate, close, move } = useTabs();
  const [dragFrom, setDragFrom] = useState<number | null>(null);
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
          draggable
          onDragStart={() => setDragFrom(i)}
          onDragOver={(e) => e.preventDefault()}
          onDrop={() => {
            if (dragFrom !== null) move(dragFrom, i);
            setDragFrom(null);
          }}
          onMouseDown={(e) => {
            if (e.button === 1) {
              e.preventDefault();
              close(tab.id);
            }
          }}
          onClick={() => activate(tab.id)}
        >
          {waiting[tab.id] ? (
            <span className="tab-question" title="?">❓</span>
          ) : (
            tab.state !== "placeholder" && <span className={`tab-dot ${tab.state}`} aria-hidden="true" />
          )}
          <span className={`badge ${tab.protocol}`}>{PROTOCOL_BADGE[tab.protocol]}</span>
          <span className="tab-title">{tab.title}</span>
          {tab.info?.legacy && <span className="warn-text" title="⚠">⚠</span>}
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
      <button className="tab-new" onClick={onNewTab} aria-label={t("tabs.new")} title={t("tabs.new")}>
        ＋
      </button>
    </div>
  );
}
