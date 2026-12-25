import { useTransfers } from "./transfers";

beforeEach(() => useTransfers.setState({ byTab: {} }));

const rows = (tab = "t1") => useTransfers.getState().byTab[tab] ?? [];

test("queued → progress → finished updates one row", () => {
  const s = useTransfers.getState();
  s.apply("t1", { type: "queued", id: 1, direction: "up", label: "a.txt" });
  expect(rows()[0]).toMatchObject({ id: 1, state: "queued", label: "a.txt", direction: "up" });
  s.apply("t1", { type: "progress", id: 1, doneBytes: 5, totalBytes: 10, file: "a.txt" });
  expect(rows()[0]).toMatchObject({ state: "running", doneBytes: 5, totalBytes: 10 });
  s.apply("t1", { type: "finished", id: 1, files: 1, skipped: 0, linksOut: 0, linkNames: [] });
  expect(rows()).toHaveLength(1);
  expect(rows()[0]).toMatchObject({ state: "done", files: 1, skipped: 0 });
});

test("failed keeps code and file", () => {
  const s = useTransfers.getState();
  s.apply("t1", { type: "queued", id: 2, direction: "down", label: "x" });
  s.apply("t1", { type: "failed", id: 2, code: "files.remote_io", file: "x.bin" });
  expect(rows()[0]).toMatchObject({ state: "failed", code: "files.remote_io", file: "x.bin" });
});

test("clearFinished keeps running rows", () => {
  const s = useTransfers.getState();
  s.apply("t1", { type: "queued", id: 1, direction: "up", label: "a" });
  s.apply("t1", { type: "queued", id: 2, direction: "up", label: "b" });
  s.apply("t1", { type: "queued", id: 3, direction: "up", label: "c" });
  s.apply("t1", { type: "finished", id: 1, files: 1, skipped: 0, linksOut: 0, linkNames: [] });
  s.apply("t1", { type: "cancelled", id: 2 });
  s.clearFinished("t1");
  expect(rows().map((r) => r.id)).toEqual([3]);
});

test("tabs are independent and clearTab removes all", () => {
  const s = useTransfers.getState();
  s.apply("t1", { type: "queued", id: 1, direction: "up", label: "a" });
  s.apply("t2", { type: "queued", id: 1, direction: "down", label: "b" });
  s.clearTab("t1");
  expect(rows("t1")).toEqual([]);
  expect(rows("t2")).toHaveLength(1);
});
