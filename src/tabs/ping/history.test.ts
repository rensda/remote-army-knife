import { describe, expect, it } from "vitest";
import { applyEvent, emptyHistory, resetHistory } from "./history";
import type { PingEvent } from "../../types";

const reply = (atMs: number, ms: number): PingEvent => ({
  kind: "attempt",
  atMs,
  method: "icmp",
  port: null,
  outcome: "reply",
  ms,
  mode: "icmp",
});
const lost = (atMs: number): PingEvent => ({
  kind: "attempt",
  atMs,
  method: "icmp",
  port: null,
  outcome: "lost",
  ms: null,
  mode: "icmp",
});
const run = (events: PingEvent[]) => events.reduce(applyEvent, emptyHistory());

describe("ping history", () => {
  it("counts replies and computes statistics", () => {
    const h = run([reply(1000, 2), reply(2000, 4)]);
    expect(h).toMatchObject({ sent: 2, lost: 0, min: 2, avg: 3, max: 4, reachable: true });
  });

  it("tracks lost attempts and reachability changes", () => {
    let h = run([reply(1000, 2), lost(2000)]);
    expect(h).toMatchObject({ lost: 1, reachable: false, since: 2000 });
    h = applyEvent(h, reply(3000, 5));
    expect(h).toMatchObject({ reachable: true, since: 3000 });
  });

  it("counts refused as a reply", () => {
    const h = run([{ kind: "attempt", atMs: 1000, method: "tcp", port: 22, outcome: "refused", ms: 3, mode: "tcp" }]);
    expect(h).toMatchObject({ reachable: true, min: 3, avg: 3, max: 3, mode: "tcp" });
    expect(h.rows[0].port).toBe(22);
  });

  it("marks slow from 100 ms", () => {
    expect(run([reply(1, 150)]).rows[0].slow).toBe(true);
    expect(run([reply(1, 99)]).rows[0].slow).toBe(false);
  });

  it("limits rows to 500 and bars to 60", () => {
    const events = Array.from({ length: 600 }, (_, i) => reply(i, 1));
    const h = run(events);
    expect(h.rows).toHaveLength(500);
    expect(h.bars).toHaveLength(60);
    expect(h.rows[0].atMs).toBe(599);
    expect(h.bars[59].atMs).toBe(599);
    expect(h.sent).toBe(600);
  });

  it("handles unresolved and resolved", () => {
    let h = run([reply(1, 1)]);
    h = applyEvent(h, { kind: "unresolved", atMs: 5 });
    expect(h.unresolved).toBe(true);
    expect(h.sent).toBe(1);
    h = applyEvent(h, { kind: "resolved", ip: "10.0.0.1" });
    expect(h).toMatchObject({ unresolved: false, ip: "10.0.0.1" });
  });

  it("remembers that ICMP is denied, also across a reset", () => {
    let h = applyEvent(emptyHistory(), { kind: "icmpDenied" });
    expect(h).toMatchObject({ icmpDenied: true, sent: 0 });
    h = resetHistory(applyEvent(h, reply(1, 1)));
    expect(h).toMatchObject({ icmpDenied: true, sent: 0 });
    expect(emptyHistory().icmpDenied).toBe(false);
  });

  it("reset keeps ip and mode, then counts on", () => {
    let h = applyEvent(emptyHistory(), { kind: "resolved", ip: "10.0.0.1" });
    h = [reply(1, 1), reply(2, 1), lost(3)].reduce(applyEvent, h);
    h = resetHistory(h);
    expect(h).toMatchObject({ sent: 0, lost: 0, ip: "10.0.0.1", rows: [], bars: [], reachable: null });
    h = applyEvent(h, reply(4, 7));
    expect(h.sent).toBe(1);
    expect(h.bars).toHaveLength(1);
    expect(h.ip).toBe("10.0.0.1");
  });
});
