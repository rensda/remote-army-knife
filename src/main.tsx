import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { listen } from "@tauri-apps/api/event";
import App from "./App";
import DetachedWindow from "./layout/DetachedWindow";
import { api } from "./api";
import i18n, { detectLanguage, initI18n } from "./i18n";
import { applyAppearance, initRootMarkers, type Appearance } from "./lib/theme";
import "./styles/theme.css";
import "./styles/app.css";

async function start() {
  // Before any await: the first paint must already have the OS and system theme tokens.
  let unsubscribeTheme = initRootMarkers();

  const settings = await api.settingsGet().catch(() => null);
  const lang = detectLanguage(navigator.language, settings?.language ?? null);
  await initI18n(lang);
  document.documentElement.lang = lang;

  // OS look and light/dark theme; every window (main and detached) runs this entry.
  unsubscribeTheme();
  unsubscribeTheme = applyAppearance(settings?.appearance);
  void listen<Appearance>("appearance-changed", (e) => {
    unsubscribeTheme();
    unsubscribeTheme = applyAppearance(e.payload);
  }).catch(() => {});

  // The native Mac menu follows the UI language (no-op on other systems).
  const syncMenu = (l: string) => void api.setMenuLanguage(l).catch(() => {});
  syncMenu(lang);
  i18n.on("languageChanged", syncMenu);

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
