import { fireEvent, render, screen } from "@testing-library/react";
import { createRef } from "react";
import SessionTree from "./SessionTree";
import { useVault } from "../stores/vault";
import type { SessionSummary } from "../types";

const session = (id: string, name: string, folderId: string | null): SessionSummary => ({
  id,
  folderId,
  name,
  protocol: "ssh",
  host: "h",
  port: 22,
  username: null,
  favorite: false,
  authKind: "password",
});

function stubPoint(el: Element) {
  Object.defineProperty(document, "elementFromPoint", { value: vi.fn(() => el), configurable: true, writable: true });
}

function setup(extra?: { sessions?: SessionSummary[]; icons?: Record<string, string | null>; collapsed?: string[] }) {
  useVault.setState({
    tree: {
      folders: [
        { id: "f1", parentId: null, name: "Prod", icon: extra?.icons?.f1 ?? null },
        { id: "f2", parentId: "f1", name: "Web", icon: extra?.icons?.f2 ?? null },
      ],
      sessions: [session("s1", "db01", null), ...(extra?.sessions ?? [])],
    },
  });
  const props = {
    searchRef: createRef<HTMLInputElement>(),
    selection: null,
    onSelect: vi.fn(),
    onConnect: vi.fn(),
    onQuickConnect: vi.fn(),
    onContextMenu: vi.fn(),
    onMoveSession: vi.fn(),
    onMoveFolder: vi.fn(),
    collapsed: new Set<string>(extra?.collapsed ?? []),
    onCollapsedChange: vi.fn(),
  };
  render(<SessionTree {...props} />);
  return props;
}

function drag(from: Element, to: Element) {
  stubPoint(to);
  fireEvent.pointerDown(from, { button: 0, clientX: 5, clientY: 5 });
  fireEvent.pointerMove(window, { clientX: 5, clientY: 60, buttons: 1 });
  fireEvent.pointerUp(window, { clientX: 5, clientY: 60 });
}

test("dragging a session onto a folder moves it", () => {
  const p = setup();
  drag(screen.getByText("db01"), screen.getByText(/Web/));
  expect(p.onMoveSession).toHaveBeenCalledWith("s1", "f2");
});

test("dragging a folder to the empty tree area moves it to the top level", () => {
  const p = setup();
  drag(screen.getByText(/Web/), screen.getByRole("tree"));
  expect(p.onMoveFolder).toHaveBeenCalledWith("f2", null);
});

test("a folder cannot be dropped into itself", () => {
  const p = setup();
  drag(screen.getByText(/Prod/), screen.getByText(/Prod/));
  expect(p.onMoveFolder).not.toHaveBeenCalled();
});

test("double click still connects", () => {
  const p = setup();
  fireEvent.doubleClick(screen.getByText("db01"));
  expect(p.onConnect).toHaveBeenCalledWith("s1");
});

const fav = (id: string, name: string, folderId: string | null): SessionSummary => ({ ...session(id, name, folderId), favorite: true });

test("favorites group lists starred sessions in addition to their folder", () => {
  setup({ sessions: [fav("s3", "zeta", "f2"), fav("s2", "alpha", "f1")] });
  const rows = screen.getAllByRole("treeitem");
  expect(rows[0]).toHaveTextContent("★ Favorites");
  expect(rows[1]).toHaveTextContent("alpha");
  expect(rows[2]).toHaveTextContent("zeta");
  expect(screen.getAllByText("zeta")).toHaveLength(2);
  expect(screen.getAllByText("alpha")).toHaveLength(2);
});

test("favorites group is hidden without visible favorites", () => {
  setup({ sessions: [fav("s2", "alpha", "f1")] });
  expect(screen.getByText(/Favorites/)).toBeInTheDocument();
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "db01" } });
  expect(screen.queryByText(/Favorites/)).not.toBeInTheDocument();
});

test("favorites group is hidden when nothing is starred", () => {
  setup();
  expect(screen.queryByText(/Favorites/)).not.toBeInTheDocument();
});

test("favorites group cannot be a drop target", () => {
  setup({ sessions: [fav("s2", "alpha", "f1")] });
  const group = screen.getAllByRole("treeitem")[0];
  expect(group).not.toHaveAttribute("data-drop");
});

test("favorites group cannot be dragged", () => {
  const p = setup({ sessions: [fav("s2", "alpha", "f1")] });
  drag(screen.getByText(/Favorites/), screen.getByRole("tree"));
  expect(p.onMoveFolder).not.toHaveBeenCalled();
  expect(p.onMoveSession).not.toHaveBeenCalled();
});

test("collapsing calls onCollapsedChange with the folder id and __favorites__", () => {
  const p = setup({ sessions: [fav("s2", "alpha", "f1")] });
  fireEvent.doubleClick(screen.getByText("Prod"));
  expect(p.onCollapsedChange).toHaveBeenLastCalledWith(new Set(["f1"]));
  fireEvent.doubleClick(screen.getByText(/Favorites/));
  expect(p.onCollapsedChange).toHaveBeenLastCalledWith(new Set(["__favorites__"]));
});

test("a collapsed favorites group hides its sessions", () => {
  setup({ sessions: [fav("s2", "alpha", "f1")], collapsed: ["__favorites__"] });
  expect(screen.getAllByText("alpha")).toHaveLength(1);
});

test("favorite session in the group connects on double click", () => {
  const p = setup({ sessions: [fav("s2", "alpha", null)] });
  fireEvent.doubleClick(screen.getAllByText("alpha")[0]);
  expect(p.onConnect).toHaveBeenCalledWith("s2");
});

test("folder row shows its icon, unknown key falls back to folder", () => {
  const { container } = { container: document.body };
  setup({ icons: { f1: "server", f2: "rack" } });
  expect(container.querySelector('[data-icon="server"]')).not.toBeNull();
  expect(container.querySelector('[data-icon="folder"]')).not.toBeNull();
  expect(container.querySelector('[data-icon="rack"]')).toBeNull();
});

test("a session in the favorites group cannot be dragged onto a folder", () => {
  const p = setup({ sessions: [fav("s2", "alpha", null)] });
  drag(screen.getAllByText("alpha")[0], screen.getByText("Prod"));
  expect(p.onMoveSession).not.toHaveBeenCalled();
  drag(screen.getAllByText("alpha")[1], screen.getByText("Prod"));
  expect(p.onMoveSession).toHaveBeenCalledWith("s2", "f1");
});
