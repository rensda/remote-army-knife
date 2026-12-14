import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import TabBar from "./TabBar";
import { useTabs, type Tab } from "../stores/tabs";

const tab = (id: string, title: string): Tab => ({
  id,
  sessionId: null,
  protocol: "rdp",
  title,
  state: "placeholder",
});

beforeEach(() => {
  useTabs.setState({ tabs: [tab("a", "dc01"), tab("b", "web01")], activeId: "a" });
});

test("shows protocol badge and title", () => {
  render(<TabBar onNewTab={() => {}} />);
  expect(screen.getByRole("tab", { name: /dc01/ })).toHaveTextContent("RDP");
  expect(screen.getByRole("tab", { name: /dc01/ })).toHaveAttribute("aria-selected", "true");
});

test("click activates a tab", async () => {
  render(<TabBar onNewTab={() => {}} />);
  await userEvent.click(screen.getByRole("tab", { name: /web01/ }));
  expect(useTabs.getState().activeId).toBe("b");
});

test("middle click closes tab", () => {
  render(<TabBar onNewTab={() => {}} />);
  fireEvent.mouseDown(screen.getByRole("tab", { name: /web01/ }), { button: 1 });
  expect(useTabs.getState().tabs.map((t) => t.id)).toEqual(["a"]);
});

test("close button closes tab", async () => {
  render(<TabBar onNewTab={() => {}} />);
  await userEvent.click(screen.getAllByRole("button", { name: "Close tab" })[0]);
  expect(useTabs.getState().tabs.map((t) => t.id)).toEqual(["b"]);
});

/** jsdom has no layout: `elementFromPoint` answers with the element given. */
function stubPoint(el: Element) {
  Object.defineProperty(document, "elementFromPoint", { value: vi.fn(() => el), configurable: true, writable: true });
}

test("dragging a tab onto another reorders", () => {
  render(<TabBar onNewTab={() => {}} />);
  const [a, b] = screen.getAllByRole("tab");
  stubPoint(b);
  fireEvent.pointerDown(a, { button: 0, clientX: 5, clientY: 5 });
  fireEvent.pointerMove(window, { clientX: 120, clientY: 5, buttons: 1 });
  fireEvent.pointerUp(window, { clientX: 120, clientY: 5 });
  expect(useTabs.getState().tabs.map((t) => t.id)).toEqual(["b", "a"]);
});

test("telnet tab shows the unencrypted marker", () => {
  useTabs.setState({ tabs: [{ id: "t", sessionId: null, protocol: "telnet", title: "router", state: "connected" }], activeId: "t" });
  render(<TabBar onNewTab={() => {}} />);
  expect(screen.getByRole("tab", { name: /router/ })).toContainElement(screen.getByTitle("Unencrypted"));
});

test("right_click_opens_the_tab_menu", () => {
  const onContextMenu = vi.fn();
  render(<TabBar onNewTab={() => {}} onTabContextMenu={onContextMenu} />);
  fireEvent.contextMenu(screen.getByRole("tab", { name: /web01/ }), { clientX: 40, clientY: 12 });
  expect(onContextMenu).toHaveBeenCalledWith(expect.objectContaining({ id: "b" }), 40, 12);
});

test("recording_dot_on_the_tab", () => {
  useTabs.setState({
    tabs: [{ id: "a", sessionId: null, protocol: "ssh", title: "web01", state: "connected", info: { recording: "x.txt" } }],
    activeId: "a",
  });
  render(<TabBar onNewTab={() => {}} />);
  expect(screen.getByTitle("Session Log running")).toHaveTextContent("●");
});

test("a ping tab shows the PING badge and its last time", () => {
  useTabs.setState({
    tabs: [
      { id: "p", sessionId: "s1", protocol: "ssh", kind: "ping", title: "Ping: web01", state: "connected", info: { pingMs: 2 } },
    ],
    activeId: "p",
  });
  render(<TabBar onNewTab={() => {}} />);
  const tab = screen.getByRole("tab", { name: /Ping: web01/ });
  expect(tab).toHaveTextContent("PING");
  expect(tab).not.toHaveTextContent("SSH");
  expect(tab).toHaveTextContent("Ping: web01 · 2 ms");
  expect(tab).toHaveClass("ping");
});

test("a ping tab without a reply shows no time", () => {
  useTabs.setState({
    tabs: [
      { id: "p", sessionId: "s1", protocol: "ssh", kind: "ping", title: "Ping: web01", state: "disconnected", info: { pingMs: null } },
    ],
    activeId: "p",
  });
  render(<TabBar onNewTab={() => {}} />);
  expect(screen.getByRole("tab", { name: /Ping: web01/ })).not.toHaveTextContent(" ms");
});

test("a ping tab of a telnet session shows no unencrypted marker", () => {
  useTabs.setState({
    tabs: [{ id: "p", sessionId: "s1", protocol: "telnet", kind: "ping", title: "Ping: router", state: "connected" }],
    activeId: "p",
  });
  render(<TabBar onNewTab={() => {}} />);
  expect(screen.queryByTitle("Unencrypted")).not.toBeInTheDocument();
});
