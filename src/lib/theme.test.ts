import { applyAppearance, initRootMarkers, resolveTheme } from "./theme";

type Listener = (e: { matches: boolean }) => void;

function fakeMql(matches = false) {
  const listeners = new Set<Listener>();
  const mql = {
    matches,
    addEventListener: (_: string, l: Listener) => listeners.add(l),
    removeEventListener: (_: string, l: Listener) => listeners.delete(l),
  };
  return {
    mql: mql as unknown as MediaQueryList,
    listeners,
    fire(m: boolean) {
      mql.matches = m;
      listeners.forEach((l) => l({ matches: m }));
    },
  };
}

test("resolveTheme_table", () => {
  expect(resolveTheme("light", true)).toBe("light");
  expect(resolveTheme("dark", false)).toBe("dark");
  expect(resolveTheme("system", true)).toBe("dark");
  expect(resolveTheme(undefined, false)).toBe("light");
});

test("system_follows_media_changes_live", () => {
  const root = document.createElement("div");
  const m = fakeMql(false);
  applyAppearance("system", root, m.mql);
  expect(root.dataset.theme).toBe("light");
  m.fire(true);
  expect(root.dataset.theme).toBe("dark");
  m.fire(false);
  expect(root.dataset.theme).toBe("light");
});

test("undefined_follows_system_too", () => {
  const root = document.createElement("div");
  const m = fakeMql(true);
  applyAppearance(undefined, root, m.mql);
  expect(root.dataset.theme).toBe("dark");
});

test("explicit_value_ignores_media_and_unsubscribe_removes_listener", () => {
  const root = document.createElement("div");
  const m = fakeMql(false);
  const off = applyAppearance("dark", root, m.mql);
  expect(root.dataset.theme).toBe("dark");
  m.fire(false);
  expect(root.dataset.theme).toBe("dark");
  off();
  expect(m.listeners.size).toBe(0);
});

test("unsubscribe_stops_system_following", () => {
  const root = document.createElement("div");
  const m = fakeMql(false);
  const off = applyAppearance("system", root, m.mql);
  off();
  m.fire(true);
  expect(root.dataset.theme).toBe("light");
});

test("missing_matchMedia_means_light_and_does_not_throw", () => {
  const original = window.matchMedia;
  // jsdom has none; make sure it is absent for this test
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  delete (window as any).matchMedia;
  try {
    const root = document.createElement("div");
    expect(() => applyAppearance("dark", root)).not.toThrow();
    expect(root.dataset.theme).toBe("dark");
    expect(() => applyAppearance("system", root)()).not.toThrow();
    applyAppearance("system", root);
    expect(root.dataset.theme).toBe("light");
  } finally {
    if (original) window.matchMedia = original;
  }
});

test("initRootMarkers_sets_os_and_system_theme_synchronously", () => {
  const root = document.createElement("div");
  const m = fakeMql(true);
  const off = initRootMarkers(root, { userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" }, m.mql);
  expect(root.dataset.os).toBe("mac");
  expect(root.dataset.theme).toBe("dark");
  expect(m.listeners.size).toBe(1);
  off();
  expect(m.listeners.size).toBe(0);
});
