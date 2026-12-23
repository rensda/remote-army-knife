import { useState } from "react";
import { useTranslation } from "react-i18next";
import ContextMenu, { type MenuItem } from "./ContextMenu";

export interface MenuDef {
  key: string;
  items: MenuItem[];
}

/** Application menu bar (HTML, so it is translated like the rest of the UI). */
export default function MenuBar({ menus }: { menus: MenuDef[] }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState<{ key: string; x: number; y: number } | null>(null);

  const toggle = (key: string, button: HTMLElement) => {
    const r = button.getBoundingClientRect();
    setOpen(open?.key === key ? null : { key, x: r.left, y: r.bottom });
  };

  return (
    <nav className="menubar" role="menubar">
      {menus.map((m) => (
        <button
          key={m.key}
          role="menuitem"
          aria-haspopup="menu"
          aria-expanded={open?.key === m.key}
          className={open?.key === m.key ? "open" : undefined}
          onMouseDown={(e) => {
            e.stopPropagation();
            toggle(m.key, e.currentTarget);
          }}
          // Enter, Space or a screen reader; the mouse has opened it on the press already.
          onClick={(e) => e.detail === 0 && toggle(m.key, e.currentTarget)}
          onMouseEnter={(e) => {
            if (open && open.key !== m.key) {
              const r = e.currentTarget.getBoundingClientRect();
              setOpen({ key: m.key, x: r.left, y: r.bottom });
            }
          }}
        >
          {t(`menu.${m.key}`)}
        </button>
      ))}
      {open && <ContextMenu x={open.x} y={open.y} items={menus.find((m) => m.key === open.key)!.items} onClose={() => setOpen(null)} />}
    </nav>
  );
}
