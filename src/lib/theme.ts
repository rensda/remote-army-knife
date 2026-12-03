import { osName } from "./platform";
export type Appearance = "system" | "light" | "dark";

/** The theme to show: an explicit choice wins, "system" (or unset) follows the OS. */
export function resolveTheme(a: Appearance | undefined, prefersDark: boolean): "light" | "dark" {
  if (a === "light" || a === "dark") return a;
  return prefersDark ? "dark" : "light";
}

/** The OS dark-mode query, or null where there is no matchMedia (jsdom). */
function systemQuery(): MediaQueryList | null {
  return typeof window !== "undefined" && typeof window.matchMedia === "function"
    ? window.matchMedia("(prefers-color-scheme: dark)")
    : null;
}

/**
 * Sets `data-theme` on the page root. "system" or unset follows the OS live.
 * Returns an unsubscribe function.
 */
export function applyAppearance(
  a: Appearance | undefined,
  root: HTMLElement = document.documentElement,
  mql: MediaQueryList | null = systemQuery(),
): () => void {
  root.dataset.theme = resolveTheme(a, mql?.matches ?? false);
  if (!mql || (a !== undefined && a !== "system")) return () => {};
  const onChange = (e: { matches: boolean }) => {
    root.dataset.theme = resolveTheme(a, e.matches);
  };
  mql.addEventListener("change", onChange);
  return () => mql.removeEventListener("change", onChange);
}

/**
 * Marks the page root with the OS and the system theme. Runs synchronously before
 * the first await at start-up so the first paint already has the right tokens;
 * the saved appearance replaces it once settings are loaded.
 */
export function initRootMarkers(
  root: HTMLElement = document.documentElement,
  nav: Pick<Navigator, "userAgent"> = navigator,
  mql?: MediaQueryList | null,
): () => void {
  root.dataset.os = osName(nav);
  return applyAppearance(undefined, root, mql);
}
