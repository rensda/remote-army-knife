import { terminalShortcut } from "./keys";

test.each([
  [{ ctrlKey: true, shiftKey: true, key: "C" }, "copy"],
  [{ ctrlKey: true, shiftKey: true, key: "c" }, "copy"],
  [{ ctrlKey: true, shiftKey: true, key: "v" }, "paste"],
  [{ ctrlKey: true, shiftKey: true, key: "F" }, "search"],
  [{ ctrlKey: true, shiftKey: false, key: "c" }, null], // Ctrl+C goes to the server
  [{ ctrlKey: false, shiftKey: true, key: "V" }, null],
  [{ ctrlKey: true, shiftKey: true, key: "x" }, null],
] as const)("terminalShortcut %j", (e, r) => {
  expect(terminalShortcut(e)).toBe(r);
});

test.each([
  [{ metaKey: true, ctrlKey: false, shiftKey: false, key: "c" }, "copy"],
  [{ metaKey: true, ctrlKey: false, shiftKey: false, key: "v" }, "paste"],
  [{ metaKey: true, ctrlKey: false, shiftKey: false, key: "f" }, "search"],
  [{ metaKey: false, ctrlKey: true, shiftKey: false, key: "c" }, null], // Ctrl+C goes to the server
  [{ metaKey: false, ctrlKey: true, shiftKey: true, key: "c" }, null],
  [{ metaKey: true, ctrlKey: false, shiftKey: false, key: "x" }, null],
] as const)("terminalShortcut mac %j", (e, r) => {
  expect(terminalShortcut(e, true)).toBe(r);
});

test("terminalShortcut_windows_ignores_command", () => {
  expect(terminalShortcut({ metaKey: true, ctrlKey: false, shiftKey: false, key: "c" }, false)).toBeNull();
});
