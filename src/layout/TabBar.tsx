import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useTabs } from "../stores/tabs";
import { PROTOCOL_BADGE } from "../types";

export default function TabBar({ onNewTab }: { onNewTab: () => void }) {
  const { t } = useTranslation();
  const { tabs, activeId, activate, close, move } = useTabs();
  const [dragFrom, setDragFrom] = useState<number | null>(null);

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
          <span className={`badge ${tab.protocol}`}>{PROTOCOL_BADGE[tab.protocol]}</span>
          <span className="tab-title">{tab.title}</span>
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
