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
