import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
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

  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}

start();
