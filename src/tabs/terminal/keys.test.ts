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
