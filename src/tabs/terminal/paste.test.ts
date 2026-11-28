import { needsPasteConfirm, normalizePaste, pastePreview } from "./paste";

test("needsPasteConfirm", () => {
  expect(needsPasteConfirm("ls")).toBe(false);
  expect(needsPasteConfirm("a\nb")).toBe(true);
  expect(needsPasteConfirm("a\r\nb")).toBe(true);
  expect(needsPasteConfirm("a\rb")).toBe(true);
  expect(needsPasteConfirm("cmd\n")).toBe(false); // one command plus newline
  expect(needsPasteConfirm("cmd\r\n")).toBe(false);
});

test("normalizePaste", () => {
  expect(normalizePaste("a\r\nb\nc")).toBe("a\rb\rc");
});

test("pastePreview shows the first five lines and how many more", () => {
  const text = Array.from({ length: 8 }, (_, i) => `line${i + 1}`).join("\n");
  expect(pastePreview(text)).toEqual({ lines: ["line1", "line2", "line3", "line4", "line5"], more: 3 });
});
