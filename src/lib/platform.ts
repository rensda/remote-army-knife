/** True on macOS (WKWebView's user agent contains "Macintosh" / "Mac OS X"). */
export function isMac(nav: Pick<Navigator, "userAgent"> = navigator): boolean {
  return /Mac OS X|Macintosh/.test(nav.userAgent);
}

/** The primary shortcut modifier: ⌘ on macOS, Ctrl elsewhere (the other one must not be held). */
export function primaryMod(e: { ctrlKey: boolean; metaKey: boolean }, mac = isMac()): boolean {
  return mac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
}

/** Menu label for a primary-modifier shortcut: "⌘L" on macOS, "Ctrl+L" elsewhere. */
export function shortcutLabel(key: string, mac = isMac()): string {
  return mac ? `⌘${key}` : `Ctrl+${key}`;
}

/** The look the UI follows: "mac" on macOS, "windows" everywhere else. */
export function osName(nav: Pick<Navigator, "userAgent"> = navigator): "mac" | "windows" {
  return isMac(nav) ? "mac" : "windows";
}
