import { joinPath, parentPath } from "./path";

test("a name is put behind its folder, whatever slashes the folder ends with", () => {
  expect(joinPath("/", "a")).toBe("/a");
  expect(joinPath("/srv", "a")).toBe("/srv/a");
  expect(joinPath("/srv//", "a")).toBe("/srv/a");
});

test("the parent folder", () => {
  expect(parentPath("/")).toBe("/");
  expect(parentPath("/srv")).toBe("/");
  expect(parentPath("/srv/www")).toBe("/srv");
  expect(parentPath("/srv/www//")).toBe("/srv");
});

// The server says which folder it is, and a path has room for 256 KiB of slashes.
test("a path with very many slashes does not hold up the window", () => {
  const slashes = "/".repeat(260_000);
  const start = performance.now();
  // Not `toBe`, which would print it all.
  expect(joinPath(`${slashes}x`, "a") === `${slashes}x/a`).toBe(true);
  expect(parentPath(`${slashes}x`) === slashes.slice(1)).toBe(true);
  expect(performance.now() - start).toBeLessThan(1000);
});
