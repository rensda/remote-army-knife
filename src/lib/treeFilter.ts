import type { TreeDto } from "../types";

export interface TreeFilterResult {
  folderIds: Set<string>;
  sessionIds: Set<string>;
  /** Visible sessions that are favorites (for the favorites group). */
  favoriteIds: Set<string>;
}

/**
 * Which folders and sessions to show for a search query. A session matches on name,
 * host or user; a folder matches on its name and then shows its whole subtree.
 * Ancestors of everything shown stay visible.
 */
export function filterTree(tree: TreeDto, query: string): TreeFilterResult {
  const q = query.trim().toLocaleLowerCase();
  if (!q) {
    return {
      folderIds: new Set(tree.folders.map((f) => f.id)),
      sessionIds: new Set(tree.sessions.map((s) => s.id)),
      favoriteIds: new Set(tree.sessions.filter((s) => s.favorite).map((s) => s.id)),
    };
  }

  const parent = new Map(tree.folders.map((f) => [f.id, f.parentId]));
  const children = new Map<string, string[]>();
  for (const f of tree.folders) {
    if (f.parentId) children.set(f.parentId, [...(children.get(f.parentId) ?? []), f.id]);
  }

  // Folders whose name matches, plus all their descendants.
  const inMatchedFolder = new Set<string>();
  const stack = tree.folders.filter((f) => f.name.toLocaleLowerCase().includes(q)).map((f) => f.id);
  while (stack.length) {
    const id = stack.pop()!;
    if (inMatchedFolder.has(id)) continue;
    inMatchedFolder.add(id);
    stack.push(...(children.get(id) ?? []));
  }

  const sessionIds = new Set<string>();
  for (const s of tree.sessions) {
    const hit =
      (s.folderId !== null && inMatchedFolder.has(s.folderId)) ||
      s.name.toLocaleLowerCase().includes(q) ||
      s.host.toLocaleLowerCase().includes(q) ||
      (s.username ?? "").toLocaleLowerCase().includes(q);
    if (hit) sessionIds.add(s.id);
  }

  const folderIds = new Set<string>(inMatchedFolder);
  const addAncestors = (id: string | null) => {
    while (id && !folderIds.has(id)) {
      folderIds.add(id);
      id = parent.get(id) ?? null;
    }
  };
  for (const id of inMatchedFolder) addAncestors(parent.get(id) ?? null);
  for (const s of tree.sessions) if (sessionIds.has(s.id)) addAncestors(s.folderId);

  const favoriteIds = new Set(tree.sessions.filter((s) => s.favorite && sessionIds.has(s.id)).map((s) => s.id));
  return { folderIds, sessionIds, favoriteIds };
}
