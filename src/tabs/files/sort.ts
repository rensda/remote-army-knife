import type { Entry } from "../../types";

export type SortKey = "name" | "size" | "modified";
export type SortDir = "asc" | "desc";

/** Folders (and links to folders) first, in either direction. */
export function isDirLike(e: Entry): boolean {
  return e.kind === "dir" || (e.kind === "symlink" && e.linkTargetKind === "dir");
}

/** Longest file name on the usual file systems. */
const NAME_MAX = 255;
/** Combining marks in a row, more than real text puts on one letter. */
const MARKS_MAX = 8;

/**
 * What the sort reads of a name. A server can send names of 256 KiB, and with many combining marks in a
 * row the time to compare two of them grows with the square of the length: two held up the window for ten seconds.
 */
function sortKey(name: string): string {
  return name.slice(0, NAME_MAX).replace(/\p{M}+/gu, (marks) => marks.slice(0, MARKS_MAX));
}

export function sortEntries(list: Entry[], key: SortKey, dir: SortDir, lang: string): Entry[] {
  const collator = new Intl.Collator(lang, { numeric: true, sensitivity: "base" });
  const sign = dir === "asc" ? 1 : -1;
  const keys = new Map(list.map((e) => [e, sortKey(e.name)]));
  const byName = (a: Entry, b: Entry) => collator.compare(keys.get(a)!, keys.get(b)!);
  return [...list].sort((a, b) => {
    const da = isDirLike(a);
    const db = isDirLike(b);
    if (da !== db) return da ? -1 : 1;
    let c = 0;
    if (key === "size") c = a.size - b.size;
    if (key === "modified") {
      // unknown dates always last
      if (a.modified === null || b.modified === null) {
        if (a.modified !== b.modified) return a.modified === null ? 1 : -1;
      } else c = a.modified - b.modified;
    }
    if (c === 0) c = byName(a, b);
    return sign * c;
  });
}
