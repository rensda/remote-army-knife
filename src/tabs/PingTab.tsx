import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import { errorKey } from "../i18n";
import { useTabs, type Tab, type TabState } from "../stores/tabs";
import { useVault } from "../stores/vault";
import PingChart from "./ping/PingChart";
import { formatClock, formatDuration, formatMs } from "./ping/format";
import { applyEvent, emptyHistory, resetHistory, type PingHistory, type PingRow } from "./ping/history";

/** Stop of a tab's previous run (StrictMode remount, re-open): the next start waits for it. */
const stopping = new Map<string, Promise<unknown>>();

/** Dot colour in the tab bar: grey while starting or paused, then green/red. */
function tabState(h: PingHistory, paused: boolean): TabState {
  if (paused) return "connecting";
  if (h.unresolved && h.reachable == null) return "disconnected";
  if (h.reachable == null) return "connecting";
  return h.reachable ? "connected" : "disconnected";
}

/** Ping dashboard of one session (design B): status, chart, tiles, table. */
export default function PingTab({ tab }: { tab: Tab }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.language;
  const update = useTabs((s) => s.update);
  const [h, setH] = useState<PingHistory>(emptyHistory);
  const [paused, setPaused] = useState(false);
  const [target, setTarget] = useState<{ host: string; port: number } | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());

  // The session name stays shown while the vault is locked (the ping goes on).
  const liveName = useVault((s) => s.tree.sessions.find((x) => x.id === tab.sessionId)?.name ?? null);
  const name = useRef<string | null>(null);
  if (liveName) name.current = liveName;

  // Start once; stop when the tab goes away (the stop waits for its start).
  useEffect(() => {
    const id = tab.id;
    const sessionId = tab.sessionId;
    let alive = true;
    const run = (stopping.get(id) ?? Promise.resolve()).then(() =>
      alive && sessionId
        ? api.pingStart(id, sessionId, (e) => {
            if (alive) setH((prev) => applyEvent(prev, e));
          })
        : null,
    );
    run
      .then((tgt) => {
        if (alive && tgt) setTarget(tgt);
      })
      .catch((err) => {
        if (alive) setFailure(err instanceof ApiError ? err.code : "unknown");
      });
    return () => {
      alive = false;
      const stop = run
        .catch(() => {})
        .then(() => api.pingStop(id))
        .catch(() => {})
        .finally(() => {
          if (stopping.get(id) === stop) stopping.delete(id);
        });
      stopping.set(id, stop);
    };
  }, [tab.id, tab.sessionId]);

  // Durations ("3 min") move on between results, also while paused.
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const last: PingRow | undefined = h.rows[0];
  const lastMs = last && last.outcome !== "lost" ? last.ms : null;
  const state = failure ? "disconnected" : tabState(h, paused);
  useEffect(() => {
    update(tab.id, { state, info: { pingMs: lastMs } });
  }, [update, tab.id, state, lastMs]);

  const togglePause = () => {
    const next = !paused;
    setPaused(next);
    api.pingPause(tab.id, next).catch(() => {});
  };

  const ms = (v: number | null) => (v == null ? "–" : `${formatMs(v, lang)} ms`);

  let status: { text: string; tone: "ok" | "bad" | "idle" };
  if (failure) status = { text: t(errorKey(failure)), tone: "bad" };
  // Paused: no claim about reachability (the last result grows stale) and no "since" line.
  else if (paused) status = { text: t("ping.paused"), tone: "idle" };
  else if (h.unresolved) status = { text: t("ping.unresolved"), tone: "bad" };
  else if (h.reachable == null) status = { text: t("ping.starting"), tone: "idle" };
  else if (h.reachable) status = { text: t("ping.reachable"), tone: "ok" };
  else status = { text: t("ping.unreachable"), tone: "bad" };
  const tone = status.tone;

  const since =
    !paused && h.since != null && h.reachable != null
      ? t(h.reachable ? "ping.since_reachable" : "ping.since_unreachable", {
          time: formatClock(h.since),
          duration: formatDuration(now - h.since),
        })
      : null;

  const tcpPort = h.rows.find((r) => r.method === "tcp")?.port ?? target?.port;
  const viaTcp = h.icmpDenied ? "ping.via_tcp_icmp_denied" : "ping.via_tcp";
  const method = h.sent === 0 ? null : h.mode === "tcp" ? t(viaTcp, { port: tcpPort }) : t("ping.via_icmp");
  const who = [name.current ?? target?.host, h.ip].filter(Boolean).join(" · ");

  const lostText =
    h.sent === 0
      ? "0"
      : `${h.lost} · ${new Intl.NumberFormat(lang, { maximumFractionDigits: 1 }).format((h.lost / h.sent) * 100)} %`;
  const tiles: [string, string][] = [
    [t("ping.sent"), String(h.sent)],
    [t("ping.lost"), lostText],
    [t("ping.min"), ms(h.min)],
    [t("ping.avg"), ms(h.avg)],
    [t("ping.max"), ms(h.max)],
  ];

  const result = (r: PingRow) =>
    r.outcome === "lost"
      ? t("ping.no_reply")
      : r.outcome === "refused"
        ? t("ping.refused")
        : r.slow
          ? t("ping.reply_slow")
          : t("ping.reply");
  const resultClass = (r: PingRow) => (r.outcome === "lost" ? "lost" : r.slow ? "slow" : "");

  return (
    <div className="ping-tab">
      <div className="ping-top">
        <div className="ping-card ping-status">
          <div className={`ping-state ${tone}`}>
            <span className="ping-state-dot" aria-hidden="true" />
            <span className="ping-state-text">{status.text}</span>
          </div>
          <div className="ping-big">
            {lastMs == null ? "–" : formatMs(lastMs, lang)}
            <span className="ping-big-unit"> ms</span>
          </div>
          <div className="ping-meta">
            {who && <div>{who}</div>}
            {since && <div>{since}</div>}
            {method && <div>{method}</div>}
            {h.icmpDenied && <div className="muted small selectable">{t("ping.icmp_denied_hint")}</div>}
          </div>
          <div className="ping-actions">
            <button className="primary" onClick={togglePause} disabled={failure != null}>
              {paused ? t("ping.resume") : t("ping.pause")}
            </button>
            <button onClick={() => setH(resetHistory)}>{t("ping.reset")}</button>
          </div>
        </div>
        <PingChart bars={h.bars} />
      </div>

      <div className="ping-tiles">
        {tiles.map(([label, value]) => (
          <div key={label} className="ping-card ping-tile">
            <div className="ping-tile-label">{label}</div>
            <div className="ping-tile-value">{value}</div>
          </div>
        ))}
      </div>

      <div className="ping-card ping-table" role="table">
        <div className="ping-row ping-head" role="row">
          <span role="columnheader">{t("ping.col_time")}</span>
          <span role="columnheader">{t("ping.col_result")}</span>
          <span role="columnheader">{t("ping.col_method")}</span>
          <span role="columnheader" className="num">
            {t("ping.col_ms")}
          </span>
        </div>
        <div className="ping-table-body" role="rowgroup">
          {h.rows.map((r, i) => (
            <div key={h.sent - i} className="ping-row" role="row">
              <span role="cell" className="muted">
                {formatClock(r.atMs)}
              </span>
              <span role="cell" className={resultClass(r)}>
                {result(r)}
              </span>
              <span role="cell">{r.method === "tcp" ? `TCP ${r.port ?? ""}`.trim() : "ICMP"}</span>
              <span role="cell" className="num">
                {ms(r.outcome === "lost" ? null : r.ms)}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
