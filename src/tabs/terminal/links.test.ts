import { vi } from "vitest";
import { activateLink, linkKind, rangeText } from "./links";

test("links open only with Ctrl and only http(s)", () => {
  const open = vi.fn();
  activateLink({ ctrlKey: false }, "https://example.com", open);
  activateLink({ ctrlKey: true }, "file:///C:/Windows/system32/calc.exe", open);
  activateLink({ ctrlKey: true }, "javascript:alert(1)", open);
  activateLink({ ctrlKey: true }, "ms-settings:privacy", open);
  expect(open).not.toHaveBeenCalled();
  activateLink({ ctrlKey: true }, "https://example.com/a?b=1", open);
  activateLink({ ctrlKey: true }, "HTTP://example.com", open);
  expect(open).toHaveBeenCalledTimes(2);
});

test("on mac links open with Command-click, not Ctrl-click", () => {
  const open = vi.fn();
  activateLink({ ctrlKey: true, metaKey: false }, "https://example.com", open, true);
  expect(open).not.toHaveBeenCalled();
  activateLink({ ctrlKey: false, metaKey: true }, "https://example.com", open, true);
  activateLink({ ctrlKey: false, metaKey: true }, "file:///etc/passwd", open, true);
  expect(open).toHaveBeenCalledTimes(1);
});

it("treats an OSC 8 link whose text is its target as plain", () => {
  expect(linkKind("https://a.example/x", " https://a.example/x ")).toBe("terminal");
  expect(linkKind("https://evil.example", "https://bank.example")).toBe("terminal_hidden");
  expect(linkKind("https://evil.example", "Bank")).toBe("terminal_hidden");
});

it("joins a link that wraps over two lines", () => {
  const lines = ["see https://a.example/very", "/long/path done"];
  const text = rangeText(lines, { start: { x: 5, y: 10 }, end: { x: 10, y: 11 } });
  expect(text).toBe("https://a.example/very/long/path");
  expect(linkKind("https://a.example/very/long/path", text)).toBe("terminal");
});
