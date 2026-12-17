import type { PingEvent } from "../../types";

export const SLOW_MS = 100;
export const MAX_ROWS = 500;
export const MAX_BARS = 60;

export interface PingRow {
  atMs: number;
  method: "icmp" | "tcp";
  port?: number;
  outcome: "reply" | "refused" | "lost";
  ms: number | null;
  slow: boolean;
}

export interface PingHistory {
  ip: string | null;
  unresolved: boolean;
  /** ICMP is not permitted on this computer; the run pings by TCP only. */
  icmpDenied: boolean;
  /** Newest first, at most 500. */
  rows: PingRow[];
  /** Oldest first, at most 60. */
  bars: PingRow[];
  sent: number;
  lost: number;
  min: number | null;
  avg: number | null;
  max: number | null;
  reachable: boolean | null;
  since: number | null;
  mode: "icmp" | "tcp";
}

export function emptyHistory(): PingHistory {
  return {
    ip: null,
    unresolved: false,
    icmpDenied: false,
    rows: [],
    bars: [],
    sent: 0,
    lost: 0,
    min: null,
    avg: null,
    max: null,
    reachable: null,
    since: null,
    mode: "icmp",
  };
}

/** Clears counters and history; keeps the resolved address, the current mode and whether ICMP is denied. */
export function resetHistory(h: PingHistory): PingHistory {
  return { ...emptyHistory(), ip: h.ip, mode: h.mode, icmpDenied: h.icmpDenied };
}

export function applyEvent(h: PingHistory, e: PingEvent): PingHistory {
  if (e.kind === "resolved") return { ...h, ip: e.ip, unresolved: false };
  if (e.kind === "unresolved") return { ...h, unresolved: true };
  if (e.kind === "icmpDenied") return { ...h, icmpDenied: true };

  const replied = e.outcome !== "lost";
  const row: PingRow = {
    atMs: e.atMs,
    method: e.method,
    ...(e.port != null ? { port: e.port } : {}),
    outcome: e.outcome,
    ms: e.ms,
    slow: replied && e.ms != null && e.ms >= SLOW_MS,
  };
  const replies = h.sent - h.lost;
  let { min, avg, max } = h;
  if (replied && e.ms != null) {
    min = min == null ? e.ms : Math.min(min, e.ms);
    max = max == null ? e.ms : Math.max(max, e.ms);
    avg = avg == null ? e.ms : (avg * replies + e.ms) / (replies + 1);
  }
  const changed = h.reachable !== replied;
  return {
    ...h,
    rows: [row, ...h.rows].slice(0, MAX_ROWS),
    bars: [...h.bars, row].slice(-MAX_BARS),
    sent: h.sent + 1,
    lost: h.lost + (replied ? 0 : 1),
    min,
    avg,
    max,
    reachable: replied,
    since: changed ? e.atMs : h.since,
    mode: e.mode,
  };
}
