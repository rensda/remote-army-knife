import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import MacToolbar from "./MacToolbar";

afterEach(cleanup);

function setup(over: Partial<React.ComponentProps<typeof MacToolbar>> = {}) {
  const p = {
    sidebar: true,
    onToggleSidebar: vi.fn(),
    onNewSession: vi.fn(),
    onConnect: vi.fn(),
    connectDisabled: false,
    onLock: vi.fn(),
    testBuild: false,
    ...over,
  };
  const { container } = render(<MacToolbar {...p} />);
  return { p, container };
}

test("has_four_buttons_with_their_names_and_each_click_calls_its_handler", async () => {
  const { p } = setup();
  await userEvent.click(screen.getByRole("button", { name: "Show sidebar (⌘⇧B)" }));
  await userEvent.click(screen.getByRole("button", { name: "New session…" }));
  await userEvent.click(screen.getByRole("button", { name: "Connect" }));
  await userEvent.click(screen.getByRole("button", { name: "Lock (⌘L)" }));
  expect(p.onToggleSidebar).toHaveBeenCalledOnce();
  expect(p.onNewSession).toHaveBeenCalledOnce();
  expect(p.onConnect).toHaveBeenCalledOnce();
  expect(p.onLock).toHaveBeenCalledOnce();
});

test("connect_is_disabled_when_nothing_can_be_connected", async () => {
  const { p } = setup({ connectDisabled: true });
  const b = screen.getByRole("button", { name: "Connect" });
  expect(b).toBeDisabled();
  await userEvent.click(b);
  expect(p.onConnect).not.toHaveBeenCalled();
});

test("the_container_is_a_drag_region", () => {
  const { container } = setup();
  expect(container.firstElementChild).toHaveAttribute("data-tauri-drag-region");
});

test("test_build_marker_shows_only_for_a_test_build", () => {
  setup({ testBuild: true });
  expect(screen.getByText("TEST-BUILD")).toBeInTheDocument();
  cleanup();
  setup({ testBuild: false });
  expect(screen.queryByText("TEST-BUILD")).not.toBeInTheDocument();
});
