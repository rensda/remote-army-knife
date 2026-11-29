import { renderHook } from "@testing-library/react";
import { tabCommands, useTabCommand } from "./tabCommands";

test("commands reach the handler of their tab only", () => {
  const a = vi.fn();
  const b = vi.fn();
  renderHook(() => useTabCommand("a", a));
  renderHook(() => useTabCommand("b", b));
  tabCommands.send("a", "disconnect");
  expect(a).toHaveBeenCalledWith("disconnect");
  expect(b).not.toHaveBeenCalled();
});

test("unmounted tabs no longer receive commands", () => {
  const a = vi.fn();
  const { unmount } = renderHook(() => useTabCommand("a", a));
  unmount();
  tabCommands.send("a", "reconnect");
  expect(a).not.toHaveBeenCalled();
});

test("the latest handler is used without resubscribing", () => {
  const first = vi.fn();
  const second = vi.fn();
  const { rerender } = renderHook(({ h }) => useTabCommand("a", h), { initialProps: { h: first } });
  rerender({ h: second });
  tabCommands.send("a", "ctrlAltDel");
  expect(first).not.toHaveBeenCalled();
  expect(second).toHaveBeenCalledWith("ctrlAltDel");
});
