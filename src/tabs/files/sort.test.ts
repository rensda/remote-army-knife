import { sortEntries } from "./sort";
import type { Entry } from "../../types";

const e = (
  name: string,
  kind: Entry["kind"] = "file",
  size = 0,
  modified: number | null = null,
  link: Entry["linkTargetKind"] = null,
): Entry => ({
  name,
  kind,
  size,
  modified,
  mode: null,
  linkTargetKind: link,
});

test("dirs first, natural name order", () => {
  const out = sortEntries([e("b"), e("a10"), e("a2"), e("z", "dir"), e("ln", "symlink", 0, null, "dir")], "name", "asc", "en");
  expect(out.map((x) => x.name)).toEqual(["ln", "z", "a2", "a10", "b"]);
});

test("descending name keeps dirs first", () => {
  const out = sortEntries([e("a"), e("b"), e("d", "dir")], "name", "desc", "en");
  expect(out.map((x) => x.name)).toEqual(["d", "b", "a"]);
});

test("size desc keeps dirs first", () => {
  const out = sortEntries([e("small", "file", 1), e("big", "file", 100), e("dir", "dir", 4096)], "size", "desc", "en");
  expect(out.map((x) => x.name)).toEqual(["dir", "big", "small"]);
});

test("modified sorts unknown dates last", () => {
  const out = sortEntries([e("none"), e("old", "file", 0, 10), e("new", "file", 0, 20)], "modified", "asc", "en");
  expect(out.map((x) => x.name)).toEqual(["old", "new", "none"]);
});

test("does not mutate the input", () => {
  const input = [e("b"), e("a")];
  sortEntries(input, "name", "asc", "en");
  expect(input.map((x) => x.name)).toEqual(["b", "a"]);
});

// The engine compares two names with this many combining marks in a row for about ten seconds.
test("very long names of the server do not hold up the window", () => {
  const marks = "\u0301\u0323".repeat(65_000);
  const start = performance.now();
  const out = sortEntries([e(`b${marks}`), e(`a${marks}2`), e(`a${marks}1`)], "name", "asc", "en");
  expect(performance.now() - start).toBeLessThan(1000);
  // The names stay whole. Two with the same start stay in the order of the server.
  expect(out.map((x) => `${x.name[0]}${x.name.length}${x.name.slice(-1)}`)).toEqual(["a1300022", "a1300021", "b130001\u0323"]);
});

test("the longest name of a file system and the marks on a letter count in full", () => {
  const long = "x".repeat(254);
  const letter = "o\u031B\u0323\u0301";
  const out = sortEntries([e(`${long}b`), e(`${long}a`), e(`${letter}2`), e(`${letter}1`)], "name", "asc", "en");
  expect(out.map((x) => x.name)).toEqual([`${letter}1`, `${letter}2`, `${long}a`, `${long}b`]);
});
