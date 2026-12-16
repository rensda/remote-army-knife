import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { listen } from "@tauri-apps/api/event";
import App from "./App";
import DetachedWindow from "./layout/DetachedWindow";
import { api } from "./api";
import { listenAppMenu } from "./lib/appMenu";
import { detectLanguage, initI18n } from "./i18n";
import { applyAppearance, initRootMarkers, type Appearance } from "./lib/theme";
import { installCspStyles } from "./lib/cspStyles";
import "./styles/theme.css";
import "./styles/app.css";

// Before xterm.js or anything else writes inline styles (CSP without 'unsafe-inline').
installCspStyles();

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

  // No browser context menu outside text fields (we draw our own).
  document.addEventListener("contextmenu", (e) => {
    const el = e.target as HTMLElement;
    if (!el.closest("input, textarea")) e.preventDefault();
  });

  // Windows opened with "Open in new window" show one tab (labels "tab-…", set by the core).
  const detached = getCurrentWindow().label.startsWith("tab-");
  // Native Mac menu clicks reach the main window only: a listener here would also hear events
  // emitted to other windows, so detached tab windows never register one.
  if (!detached) void listenAppMenu().catch(() => {});
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      {detached ? <DetachedWindow /> : <App />}
    </StrictMode>,
  );
}

start();
