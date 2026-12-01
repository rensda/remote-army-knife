import { filterTree } from "./treeFilter";
import type { SessionSummary, TreeDto } from "../types";

const s = (id: string, folderId: string | null, name: string, host = "h", username: string | null = null): SessionSummary => ({
  id,
  folderId,
  name,
  protocol: "ssh",
  host,
  port: 22,
  username,
  favorite: false,
  authKind: "none",
});

const tree: TreeDto = {
  folders: [
    { id: "top", parentId: null, name: "Kunde Müller", icon: null },
    { id: "sub", parentId: "top", name: "Server", icon: null },
    { id: "other", parentId: null, name: "Zuhause", icon: null },
  ],
  sessions: [
    s("web", "sub", "web01", "web01.example"),
    s("db", "sub", "db01", "10.0.0.7", "postgres"),
    s("pi", "other", "raspberry", "pi.local"),
    s("loose", null, "router", "192.168.1.1"),
  ],
};

test("empty query keeps everything", () => {
  const r = filterTree(tree, "  ");
  expect(r.sessionIds.size).toBe(4);
  expect(r.folderIds.size).toBe(3);
});

test("matches name, host and user case-insensitively", () => {
  expect([...filterTree(tree, "WEB").sessionIds]).toEqual(["web"]);
  expect([...filterTree(tree, "10.0.0").sessionIds]).toEqual(["db"]);
  expect([...filterTree(tree, "postgres").sessionIds]).toEqual(["db"]);
});

test("filterTree keeps parents of matches", () => {
  const r = filterTree(tree, "db01");
  expect([...r.folderIds].sort()).toEqual(["sub", "top"]);
  expect(r.folderIds.has("other")).toBe(false);
});

test("a matching folder name shows the folder and its whole subtree", () => {
  const r = filterTree(tree, "müller");
  expect([...r.sessionIds].sort()).toEqual(["db", "web"]);
  expect([...r.folderIds].sort()).toEqual(["sub", "top"]);
});

test("filterTree handles 2000 sessions under 50ms", () => {
  const big: TreeDto = {
    folders: Array.from({ length: 100 }, (_, i) => ({ id: `f${i}`, parentId: i ? `f${i - 1}` : null, name: `F${i}`, icon: null })),
    sessions: Array.from({ length: 2000 }, (_, i) => ({
      ...s(`s${i}`, `f${i % 100}`, `server-${i}`, `10.0.${i % 255}.1`),
      favorite: i % 10 === 0,
    })),
  };
  filterTree(big, "warmup");
  const t0 = performance.now();
  const r = filterTree(big, "server-1999");
  expect(performance.now() - t0).toBeLessThan(50);
  expect([...r.sessionIds]).toEqual(["s1999"]);
  expect(r.favoriteIds.size).toBe(0);
  expect(filterTree(big, "server-1990").favoriteIds).toEqual(new Set(["s1990"]));
  expect(filterTree(big, "").favoriteIds.size).toBe(200);
});
