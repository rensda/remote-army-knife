import { keysymFor, keysymForChar } from "./keysyms";

test("latin1_characters_map_directly", () => {
  expect(keysymForChar("a")).toBe(0x61);
  expect(keysymForChar("ö")).toBe(0xf6);
  expect(keysymForChar("ß")).toBe(0xdf);
  expect(keysymForChar("€")).toBe(0x10020ac);
  expect(keysymForChar("👋")).toBe(0x101f44b);
});

test("special_keys", () => {
  expect(keysymFor("Enter", "Enter")).toBe(0xff0d);
  expect(keysymFor("Backspace", "Backspace")).toBe(0xff08);
  expect(keysymFor("ArrowLeft", "ArrowLeft")).toBe(0xff51);
  expect(keysymFor("F1", "F1")).toBe(0xffbe);
  expect(keysymFor("F12", "F12")).toBe(0xffc9);
  expect(keysymFor("Shift", "ShiftLeft")).toBe(0xffe1);
  expect(keysymFor("Shift", "ShiftRight")).toBe(0xffe2);
  expect(keysymFor("Control", "ControlRight")).toBe(0xffe4);
  expect(keysymFor("Alt", "AltLeft")).toBe(0xffe9);
  expect(keysymFor("AltGraph", "AltRight")).toBe(0xfe03);
  expect(keysymFor("Meta", "MetaLeft")).toBe(0xffeb);
  expect(keysymFor("Delete", "Delete")).toBe(0xffff);
  expect(keysymFor(" ", "Space")).toBe(0x20);
  expect(keysymFor("ö", "Semicolon")).toBe(0xf6);
});

test("unknown_is_undefined", () => {
  expect(keysymFor("Dead", "Equal")).toBeUndefined();
  expect(keysymFor("Unidentified", "")).toBeUndefined();
});
