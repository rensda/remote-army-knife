import type { Entry } from "../../types";

export type SortKey = "name" | "size" | "modified";
export type SortDir = "asc" | "desc";

/** Folders (and links to folders) first, in either direction. */
export function isDirLike(e: Entry): boolean {
  return e.kind === "dir" || (e.kind === "symlink" && e.linkTargetKind === "dir");
}

export function sortEntries(list: Entry[], key: SortKey, dir: SortDir, lang: string): Entry[] {
  const collator = new Intl.Collator(lang, { numeric: true, sensitivity: "base" });
  const sign = dir === "asc" ? 1 : -1;
  const byName = (a: Entry, b: Entry) => collator.compare(a.name, b.name);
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
