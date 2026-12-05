import { formatDate, formatMode, formatSize } from "./format";

test.each([
  [0o40755, "dir", "drwxr-xr-x"],
  [0o100644, "file", "-rw-r--r--"],
  [0o104755, "file", "-rwsr-xr-x"],
  [0o104644, "file", "-rwSr--r--"],
  [0o102755, "file", "-rwxr-sr-x"],
  [0o41777, "dir", "drwxrwxrwt"],
  [0o41776, "dir", "drwxrwxrwT"],
  [0o120777, "symlink", "lrwxrwxrwx"],
  [null, "file", ""],
] as const)("formatMode(%o, %s) = %s", (mode, kind, out) => {
  expect(formatMode(mode, kind)).toBe(out);
});

test("formatSize uses binary units and locale", () => {
  expect(formatSize(0, "en")).toBe("0 B");
  expect(formatSize(999, "en")).toBe("999 B");
  expect(formatSize(1536, "en")).toBe("1.5 KiB");
  expect(formatSize(1536, "de")).toBe("1,5 KiB");
  expect(formatSize(5 * 1024 * 1024, "en")).toBe("5 MiB");
  expect(formatSize(3.25 * 1024 ** 3, "en")).toBe("3.3 GiB");
});

test("formatDate_returns_nothing_for_a_time_it_cannot_show", () => {
  // 9e15 s is beyond the largest JavaScript date: Intl would throw a RangeError.
  expect(formatDate(9e15, "en")).toBe("");
  expect(formatDate(Number.NaN, "en")).toBe("");
  expect(formatDate(0, "en")).not.toBe("");
});
