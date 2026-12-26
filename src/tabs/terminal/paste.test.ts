import { hasControlKey, needsPasteConfirm, normalizePaste, pastePreview } from "./paste";

test("needsPasteConfirm", () => {
  expect(needsPasteConfirm("ls")).toBe(false);
  expect(needsPasteConfirm("a\nb")).toBe(true);
  expect(needsPasteConfirm("a\r\nb")).toBe(true);
  expect(needsPasteConfirm("a\rb")).toBe(true);
  expect(needsPasteConfirm("cmd\n")).toBe(false); // one command plus newline
  expect(needsPasteConfirm("cmd\r\n")).toBe(false);
});

test("hasControlKey: line breaks and other control characters, but not a tab", () => {
  for (const text of ["a\rb", "a\n", "\x00", "\x04", "\x0f", "\x1b[A", "\x7f", "\x85", "\x9b"]) expect(hasControlKey(text)).toBe(true);
  for (const text of ["", "admin", "CORP\\admin", "a\tb", "Grüße €", "用户🔑", "a\u200db\u2028"]) expect(hasControlKey(text)).toBe(false);
});

test("normalizePaste", () => {
  expect(normalizePaste("a\r\nb\nc")).toBe("a\rb\rc");
});

test("pastePreview shows the first five lines and how many more", () => {
  const text = Array.from({ length: 8 }, (_, i) => `line${i + 1}`).join("\n");
  expect(pastePreview(text)).toEqual({ lines: ["line1", "line2", "line3", "line4", "line5"], more: 3 });
});

test("sanitizePaste strips escape and control characters but keeps tab and line breaks", async () => {
  const { sanitizePaste } = await import("./paste");
  expect(sanitizePaste("ls\x1b[201~rm -rf /\r")).toBe("ls[201~rm -rf /\r");
  expect(sanitizePaste("a\tb\nc\r\nd")).toBe("a\tb\nc\r\nd");
  expect(sanitizePaste("x\x00\x07\x08\x7fy\x9b")).toBe("xy");
  expect(sanitizePaste("Grüße €")).toBe("Grüße €");
});
