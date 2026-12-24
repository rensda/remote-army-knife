import { act, fireEvent, render, screen } from "@testing-library/react";
import { createRef } from "react";
import userEvent from "@testing-library/user-event";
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

function setup() {
  useVault.setState({
    tree: {
      folders: [
        { id: "f1", parentId: null, name: "Prod" },
        { id: "f2", parentId: "f1", name: "Web" },
      ],
      sessions: [session("s1", "db01", null)],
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
    collapsed: new Set<string>(),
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

test("Enter held down in the search field connects once", async () => {
  const p = setup();
  const search = screen.getByRole("searchbox");
  await userEvent.type(search, "ssh web01{Enter>5/}");
  expect(p.onQuickConnect).toHaveBeenCalledTimes(1);
  await userEvent.clear(search);
  await userEvent.type(search, "db01{Enter>5/}");
  expect(p.onConnect).toHaveBeenCalledTimes(1);
});

test("Enter that only confirms a word of an input method does not connect", async () => {
  const p = setup();
  const search = screen.getByRole("searchbox");
  await userEvent.type(search, "db01");
  fireEvent.keyDown(search, { key: "Enter", isComposing: true });
  fireEvent.keyDown(search, { key: "Enter", keyCode: 229 });
  expect(p.onConnect).not.toHaveBeenCalled();
});

test("double click still connects", () => {
  const p = setup();
  fireEvent.doubleClick(screen.getByText("db01"));
  expect(p.onConnect).toHaveBeenCalledWith("s1");
});

test("tree renders folder SVG icon and colour class", () => {
  useVault.setState({
    tree: { folders: [{ id: "f1", parentId: null, name: "Prod", icon: "cloud", color: "teal" }], sessions: [] },
  });
  const { container } = render(
    <SessionTree
      searchRef={createRef<HTMLInputElement>()}
      selection={null}
      onSelect={vi.fn()}
      onConnect={vi.fn()}
      onQuickConnect={vi.fn()}
      onContextMenu={vi.fn()}
      onMoveSession={vi.fn()}
      onMoveFolder={vi.fn()}
      collapsed={new Set<string>()}
      onCollapsedChange={vi.fn()}
    />,
  );
  const icon = container.querySelector(".folder-icon");
  expect(icon).toHaveClass("folder-color-teal");
  expect(icon).toHaveAttribute("data-icon", "cloud");
  expect(icon?.querySelector("svg")).not.toBeNull();
  expect(screen.getByText("Prod")).not.toHaveClass("folder-color-teal");
  expect(container.textContent).not.toContain("📁");
});

test("unknown icon key renders default folder icon", () => {
  useVault.setState({
    tree: { folders: [{ id: "f1", parentId: null, name: "Prod", icon: "from-the-future", color: "sparkle" }], sessions: [] },
  });
  const { container } = render(
    <SessionTree
      searchRef={createRef<HTMLInputElement>()}
      selection={null}
      onSelect={vi.fn()}
      onConnect={vi.fn()}
      onQuickConnect={vi.fn()}
      onContextMenu={vi.fn()}
      onMoveSession={vi.fn()}
      onMoveFolder={vi.fn()}
      collapsed={new Set<string>()}
      onCollapsedChange={vi.fn()}
    />,
  );
  const icon = container.querySelector(".folder-icon");
  expect(icon).toHaveAttribute("data-icon", "folder");
  expect(icon?.className).toBe("folder-icon");
});

// ---- Favorites folder ----

const fav = (id: string, name: string, folderId: string | null): SessionSummary => ({
  ...session(id, name, folderId),
  favorite: true,
});

function setupFav(sessions: SessionSummary[], settings: Partial<import("../types").Settings> = {}) {
  const saveSettings = vi.fn(async () => {});
  useVault.setState({
    tree: { folders: [{ id: "f1", parentId: null, name: "Prod" }], sessions },
    settings: { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true, ...settings },
    saveSettings,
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
    collapsed: new Set<string>(),
    onCollapsedChange: vi.fn(),
    onFavorite: vi.fn(),
  };
  const view = render(<SessionTree {...props} />);
  return { props, saveSettings, ...view };
}

test("Favorites folder lists favourites on top, hidden when there are none", () => {
  const none = setupFav([session("s1", "db01", null)]);
  expect(screen.queryByText("Favorites")).not.toBeInTheDocument();
  none.unmount();
  setupFav([session("s1", "aaa", null), fav("s2", "zzz", "f1")]);
  const rows = screen.getAllByRole("treeitem");
  expect(rows[0]).toHaveTextContent("Favorites");
  expect(rows[0]).toHaveAttribute("data-drop", "favorites");
  expect(rows[1]).toHaveTextContent("zzz");
  expect(screen.getAllByText("zzz")).toHaveLength(2); // also at its real place
});

test("Favorites folder has no folder context menu and collapse is saved", () => {
  const { props, saveSettings } = setupFav([fav("s2", "zzz", null)]);
  fireEvent.contextMenu(screen.getByText("Favorites"));
  expect(props.onContextMenu).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("Favorites").closest("[role=treeitem]")!.querySelector(".twisty")!);
  expect(saveSettings).toHaveBeenCalledWith(expect.objectContaining({ favoritesCollapsed: true }));
  expect(screen.getAllByText("zzz")).toHaveLength(1);
});

test("Favorites starts collapsed from settings", () => {
  setupFav([fav("s2", "zzz", null)], { favoritesCollapsed: true });
  expect(screen.getAllByText("zzz")).toHaveLength(1);
});

test("a favourite row in Favorites connects on double click and opens the session menu", () => {
  const { props } = setupFav([fav("s2", "zzz", "f1")], { favoritesCollapsed: false });
  const row = screen.getAllByText("zzz")[0];
  fireEvent.doubleClick(row);
  expect(props.onConnect).toHaveBeenCalledWith("s2");
  fireEvent.contextMenu(row);
  expect(props.onContextMenu).toHaveBeenCalledWith({ kind: "session", id: "s2" }, expect.any(Number), expect.any(Number));
});

test("dropping a session on Favorites marks it favourite", () => {
  const { props } = setupFav([session("s1", "db01", null), fav("s9", "other", null)]);
  drag(screen.getByText("db01"), screen.getByText("Favorites"));
  expect(props.onFavorite).toHaveBeenCalledWith("s1");
  expect(props.onMoveSession).not.toHaveBeenCalled();
});

test("dropping from Favorites onto Favorites or elsewhere does not move the session", () => {
  const { props } = setupFav([fav("s2", "zzz", null)]);
  const fromFav = screen.getAllByText("zzz")[0];
  drag(fromFav, screen.getByText("Favorites"));
  drag(fromFav, screen.getByText("Prod"));
  drag(fromFav, screen.getByRole("tree"));
  expect(props.onMoveSession).not.toHaveBeenCalled();
  expect(props.onFavorite).not.toHaveBeenCalled();
});

test("a folder dropped on Favorites does nothing", () => {
  const { props } = setupFav([fav("s2", "zzz", null)]);
  drag(screen.getByText("Prod"), screen.getByText("Favorites"));
  expect(props.onMoveFolder).not.toHaveBeenCalled();
});

test("search filters the Favorites folder too", () => {
  setupFav([fav("s2", "zzz", "f1"), fav("s3", "qqq", null)]);
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "zzz" } });
  expect(screen.getByText("Favorites")).toBeInTheDocument();
  expect(screen.queryByText("qqq")).not.toBeInTheDocument();
  expect(screen.getAllByText("zzz")).toHaveLength(2);
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "nomatch" } });
  expect(screen.queryByText("Favorites")).not.toBeInTheDocument();
});

test("collapsed folders come from the props and a toggle reports the new set", () => {
  useVault.setState({
    tree: {
      folders: [
        { id: "f1", parentId: null, name: "Prod" },
        { id: "f2", parentId: "f1", name: "Web" },
      ],
      sessions: [],
    },
  });
  const onCollapsedChange = vi.fn();
  render(
    <SessionTree
      searchRef={createRef<HTMLInputElement>()}
      selection={null}
      onSelect={vi.fn()}
      onConnect={vi.fn()}
      onQuickConnect={vi.fn()}
      onContextMenu={vi.fn()}
      onMoveSession={vi.fn()}
      onMoveFolder={vi.fn()}
      collapsed={new Set(["f1"])}
      onCollapsedChange={onCollapsedChange}
    />,
  );
  expect(screen.queryByText("Web")).not.toBeInTheDocument();
  fireEvent.click(screen.getByText("Prod").closest("[role=treeitem]")!.querySelector(".twisty")!);
  expect(onCollapsedChange).toHaveBeenCalledWith(new Set());
});

test("the tooltip of a session shows its address without gaps or hidden characters", () => {
  setup();
  const evil = { ...session("s7", "web01", null), host: "evil\u202E.example", username: `admin@web01.corp:22${"\u3000".repeat(20)}x` };
  act(() => useVault.setState({ tree: { folders: [], sessions: [evil] } }));
  expect(screen.getByRole("treeitem", { name: /web01/ }).title).toBe("admin@web01.corp:22 x@evil.example:22");
});

test("serial session shows line summary instead of host", () => {
  useVault.setState({
    tree: {
      folders: [],
      sessions: [
        {
          ...session("s9", "console", null),
          protocol: "serial",
          host: "",
          port: 0,
          serial: { baud: 9600, dataBits: 8, parity: "none", stopBits: 1, flow: "none", lineEnd: "cr", localEcho: false },
        },
        { ...session("s8", "switch", null), protocol: "serial", host: "", port: 0 },
      ],
    },
  });
  render(
    <SessionTree
      searchRef={createRef<HTMLInputElement>()}
      selection={null}
      onSelect={vi.fn()}
      onConnect={vi.fn()}
      onQuickConnect={vi.fn()}
      onContextMenu={vi.fn()}
      onMoveSession={vi.fn()}
      onMoveFolder={vi.fn()}
      collapsed={new Set<string>()}
      onCollapsedChange={vi.fn()}
    />,
  );
  expect(screen.getAllByTitle("9600 8N1").length).toBeGreaterThan(0);
  expect(screen.queryByTitle(":0")).toBeNull();
});

test("clicking a session row moves focus into the tree", async () => {
  setup();
  await userEvent.click(screen.getByText("db01"));
  expect(screen.getByRole("tree").contains(document.activeElement)).toBe(true);
});
