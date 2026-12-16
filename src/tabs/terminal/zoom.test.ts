import { zoomKey, zoomStep } from "./zoom";

test("steps_are_clamped_to_8_to_32", () => {
  expect(zoomStep(14, 1)).toBe(15);
  expect(zoomStep(14, -1)).toBe(13);
  expect(zoomStep(32, 1)).toBe(32);
  expect(zoomStep(8, -1)).toBe(8);
});

test("ctrl_plus_minus_zero_are_recognised", () => {
  const k = (key: string, code: string, extra: Partial<KeyboardEvent> = {}) =>
    zoomKey({ ctrlKey: true, altKey: false, shiftKey: false, metaKey: false, key, code, ...extra } as KeyboardEvent);
  expect(k("+", "BracketRight")).toBe(1);
  expect(k("=", "Equal")).toBe(1);
  expect(k("+", "NumpadAdd")).toBe(1);
  expect(k("-", "Minus")).toBe(-1);
  expect(k("-", "NumpadSubtract")).toBe(-1);
  expect(k("0", "Digit0")).toBe(0);
  expect(k("0", "Numpad0")).toBe(0);
  expect(k("a", "KeyA")).toBeNull();
  expect(
    zoomKey({ ctrlKey: false, altKey: false, shiftKey: false, metaKey: false, key: "+", code: "NumpadAdd" } as KeyboardEvent),
  ).toBeNull();
  // AltGr (Ctrl+Alt) produces characters like ~ on German keyboards: not a zoom
  expect(k("~", "BracketRight", { altKey: true })).toBeNull();
});

test("command_plus_minus_zero_on_mac", () => {
  const k = (key: string, code: string, extra: Partial<KeyboardEvent> = {}) =>
    zoomKey({ ctrlKey: false, altKey: false, shiftKey: false, metaKey: true, key, code, ...extra } as KeyboardEvent, true);
  expect(k("=", "Equal")).toBe(1);
  expect(k("-", "Minus")).toBe(-1);
  expect(k("0", "Digit0")).toBe(0);
  expect(k("a", "KeyA")).toBeNull();
  expect(k("=", "Equal", { metaKey: false, ctrlKey: true })).toBeNull();
});
