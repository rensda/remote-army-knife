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
    />,
  );
  const icon = container.querySelector(".folder-icon");
  expect(icon).toHaveAttribute("data-icon", "folder");
  expect(icon?.className).toBe("folder-icon");
});
