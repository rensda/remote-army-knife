import { useTabs, type Tab } from "./tabs";

const tab = (id: string): Tab => ({
  id,
  sessionId: null,
  protocol: "ssh",
  title: id,
  state: "placeholder",
});

beforeEach(() => useTabs.setState({ tabs: [], activeId: null }));

const ids = () => useTabs.getState().tabs.map((t) => t.id);

test("open adds a tab and activates it", () => {
  useTabs.getState().open(tab("a"));
  useTabs.getState().open(tab("b"));
  expect(ids()).toEqual(["a", "b"]);
  expect(useTabs.getState().activeId).toBe("b");
});

test("closing active tab activates right neighbour, else left", () => {
  const s = useTabs.getState();
  s.open(tab("a"));
  s.open(tab("b"));
  s.open(tab("c"));
  s.activate("b");
  s.close("b");
  expect(ids()).toEqual(["a", "c"]);
  expect(useTabs.getState().activeId).toBe("c");
  s.close("c");
  expect(useTabs.getState().activeId).toBe("a");
  s.close("a");
  expect(useTabs.getState().activeId).toBeNull();
});

test("closing an inactive tab keeps the active one", () => {
  const s = useTabs.getState();
  s.open(tab("a"));
  s.open(tab("b"));
  s.close("a");
  expect(useTabs.getState().activeId).toBe("b");
});

test("move reorders tabs", () => {
  const s = useTabs.getState();
  s.open(tab("a"));
  s.open(tab("b"));
  s.open(tab("c"));
  s.move(0, 2);
  expect(ids()).toEqual(["b", "c", "a"]);
  s.move(2, 0);
  expect(ids()).toEqual(["a", "b", "c"]);
});

test("move ignores out-of-range indices", () => {
  const s = useTabs.getState();
  s.open(tab("a"));
  s.move(0, 5);
  s.move(-1, 0);
  expect(ids()).toEqual(["a"]);
});
