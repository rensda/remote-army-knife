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
