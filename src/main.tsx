import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { getCurrentWindow } from "@tauri-apps/api/window";
import App from "./App";
import DetachedWindow from "./layout/DetachedWindow";
import { api } from "./api";
import { detectLanguage, initI18n } from "./i18n";
import "./styles/theme.css";
import "./styles/app.css";

async function start() {
  const saved = await api
    .settingsGet()
    .then((s) => s.language)
    .catch(() => null);
  const lang = detectLanguage(navigator.language, saved);
  await initI18n(lang);
  document.documentElement.lang = lang;

  // No browser context menu outside text fields (we draw our own).
  document.addEventListener("contextmenu", (e) => {
    const el = e.target as HTMLElement;
    if (!el.closest("input, textarea")) e.preventDefault();
  });

  // Windows opened with "Open in new window" show one tab (labels "tab-…", set by the core).
  const detached = getCurrentWindow().label.startsWith("tab-");
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      {detached ? <DetachedWindow /> : <App />}
    </StrictMode>,
  );
}

start();
