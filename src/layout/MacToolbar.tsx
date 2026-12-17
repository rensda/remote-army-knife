import { useTranslation } from "react-i18next";

interface Props {
  sidebar: boolean;
  onToggleSidebar: () => void;
  onNewSession: () => void;
  onConnect: () => void;
  connectDisabled: boolean;
  onLock: () => void;
  testBuild: boolean;
}

const icon = {
  viewBox: "0 0 16 16",
  width: 16,
  height: 16,
  "aria-hidden": true,
  fill: "none",
  stroke: "currentColor",
  strokeWidth: 1.3,
} as const;

/**
 * Mac only: the 52 px toolbar under the overlay title bar (the traffic lights sit in its left
 * padding). The empty parts drag the window; the buttons stay clickable.
 */
export default function MacToolbar({ sidebar, onToggleSidebar, onNewSession, onConnect, connectDisabled, onLock, testBuild }: Props) {
  const { t } = useTranslation();
  const toggle = `${t("menu.toggle_sidebar")} (⌘⇧B)`;
  const lock = `${t("menu.lock")} (⌘L)`;
  const connect = t("menu.connect");
  const newSession = t("menu.new_session");
  return (
    <div className="mac-toolbar" data-tauri-drag-region>
      <button type="button" className="mac-tool" aria-label={toggle} title={toggle} aria-pressed={sidebar} onClick={onToggleSidebar}>
        <svg {...icon}>
          <rect x="1.5" y="2.5" width="13" height="11" rx="1.5" />
          <path d="M6 2.5v11" />
        </svg>
      </button>
      <button type="button" className="mac-tool" aria-label={newSession} title={newSession} onClick={onNewSession}>
        <svg {...icon}>
          <path d="M8 3v10M3 8h10" />
        </svg>
      </button>
      <button type="button" className="mac-tool" aria-label={connect} title={connect} disabled={connectDisabled} onClick={onConnect}>
        <svg {...icon}>
          <path d="M5 3.5l7 4.5-7 4.5z" />
        </svg>
      </button>
      <span className="mac-toolbar-spacer" data-tauri-drag-region />
      {testBuild && (
        <span className="mac-test-build" data-tauri-drag-region>
          TEST-BUILD
        </span>
      )}
      <button type="button" className="mac-tool" aria-label={lock} title={lock} onClick={onLock}>
        <svg {...icon}>
          <rect x="3" y="7" width="10" height="6.5" rx="1.5" />
          <path d="M5.5 7V5a2.5 2.5 0 015 0v2" />
        </svg>
      </button>
    </div>
  );
}
