import { act, renderHook } from "@testing-library/react";
import { fireEvent } from "@testing-library/react";
import { usePointerDrag } from "./pointerDrag";

function target(drop: string): HTMLElement {
  const el = document.createElement("div");
  el.dataset.drop = drop;
  const inner = document.createElement("span");
  el.appendChild(inner);
  document.body.appendChild(el);
  return inner;
}

/** jsdom has no layout, so no `elementFromPoint`: answer with a fixed element. */
function stubPoint(el: Element) {
  Object.defineProperty(document, "elementFromPoint", { value: vi.fn(() => el), configurable: true, writable: true });
}

afterEach(() => {
  document.body.innerHTML = "";
  vi.restoreAllMocks();
});

function setup() {
  const onDrop = vi.fn();
  const onOver = vi.fn();
  const { result } = renderHook(() => usePointerDrag<string>({ onDrop, onOver }));
  const source = document.createElement("div");
  document.body.appendChild(source);
  const start = (x = 10, y = 10) =>
    act(() => {
      result.current("src").onPointerDown({ button: 0, clientX: x, clientY: y } as React.PointerEvent);
    });
  return { onDrop, onOver, start };
}

test("small movement is a click, not a drag", () => {
  const { onDrop, start } = setup();
  const t = target("tab:1");
  stubPoint(t);
  start();
  fireEvent.pointerMove(window, { clientX: 12, clientY: 11, buttons: 1 });
  fireEvent.pointerUp(window, { clientX: 12, clientY: 11 });
  expect(onDrop).not.toHaveBeenCalled();
  expect(document.body.classList.contains("dragging")).toBe(false);
});

test("drag over target calls onDrop with source and target", () => {
  const { onDrop, onOver, start } = setup();
  const t = target("folder:f1");
  stubPoint(t);
  start();
  fireEvent.pointerMove(window, { clientX: 40, clientY: 40, buttons: 1 });
  expect(document.body.classList.contains("dragging")).toBe(true);
  expect(onOver).toHaveBeenLastCalledWith(t.parentElement);
  fireEvent.pointerUp(window, { clientX: 40, clientY: 40 });
  expect(onDrop).toHaveBeenCalledWith("src", t.parentElement);
  expect(onOver).toHaveBeenLastCalledWith(null);
  expect(document.body.classList.contains("dragging")).toBe(false);
});

test("drop outside any target does nothing", () => {
  const { onDrop, start } = setup();
  stubPoint(document.body);
  start();
  fireEvent.pointerMove(window, { clientX: 80, clientY: 80, buttons: 1 });
  fireEvent.pointerUp(window, { clientX: 80, clientY: 80 });
  expect(onDrop).not.toHaveBeenCalled();
});

test("escape cancels drag", () => {
  const { onDrop, start } = setup();
  stubPoint(target("root"));
  start();
  fireEvent.pointerMove(window, { clientX: 40, clientY: 40, buttons: 1 });
  fireEvent.keyDown(window, { key: "Escape" });
  fireEvent.pointerUp(window, { clientX: 40, clientY: 40 });
  expect(onDrop).not.toHaveBeenCalled();
  expect(document.body.classList.contains("dragging")).toBe(false);
});

test("only the primary button starts a drag", () => {
  const onDrop = vi.fn();
  const { result } = renderHook(() => usePointerDrag<string>({ onDrop }));
  stubPoint(target("root"));
  act(() => result.current("src").onPointerDown({ button: 2, clientX: 0, clientY: 0 } as React.PointerEvent));
  fireEvent.pointerMove(window, { clientX: 50, clientY: 50, buttons: 1 });
  fireEvent.pointerUp(window, { clientX: 50, clientY: 50 });
  expect(onDrop).not.toHaveBeenCalled();
});

test("a drag released outside the window ends when the pointer comes back", () => {
  const { onDrop, start } = setup();
  stubPoint(target("folder:f1"));
  start();
  fireEvent.pointerMove(window, { clientX: 40, clientY: 40, buttons: 1 });
  expect(document.body.classList.contains("dragging")).toBe(true);
  // button released outside: no pointerup, the next move has no button held
  fireEvent.pointerMove(window, { clientX: 50, clientY: 50, buttons: 0 });
  expect(document.body.classList.contains("dragging")).toBe(false);
  fireEvent.pointerUp(window, { clientX: 50, clientY: 50 });
  expect(onDrop).not.toHaveBeenCalled();
});

test("pointercancel and window blur end the drag", () => {
  const { onDrop, start } = setup();
  stubPoint(target("root"));
  start();
  fireEvent.pointerMove(window, { clientX: 40, clientY: 40, buttons: 1 });
  fireEvent.pointerCancel(window);
  fireEvent.pointerUp(window, { clientX: 40, clientY: 40 });
  expect(onDrop).not.toHaveBeenCalled();
  start();
  fireEvent.pointerMove(window, { clientX: 40, clientY: 40, buttons: 1 });
  fireEvent.blur(window);
  expect(document.body.classList.contains("dragging")).toBe(false);
  fireEvent.pointerUp(window, { clientX: 40, clientY: 40 });
  expect(onDrop).not.toHaveBeenCalled();
});
