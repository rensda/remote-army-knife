import { useTranslation } from "react-i18next";
import { formatMs } from "./format";
import type { PingRow } from "./history";

/** Lowest top of the y-axis, so a 1 ms LAN does not fill the chart. */
export const MIN_SCALE_MS = 10;

/** Top of the y-axis: the largest visible reply, at least 10 ms. */
export function chartScale(bars: PingRow[]): number {
  const most = bars.reduce((m, b) => (b.outcome !== "lost" && b.ms != null ? Math.max(m, b.ms) : m), 0);
  return Math.max(MIN_SCALE_MS, Math.ceil(most));
}

/** Bar chart of the last counted attempts (oldest left), one bar per attempt. */
export default function PingChart({ bars }: { bars: PingRow[] }) {
  const { t, i18n } = useTranslation();
  const top = chartScale(bars);
  return (
    <div className="ping-card ping-chart">
      <div className="ping-chart-head">
        <div className="ping-card-title">{t("ping.chart_title")}</div>
        <div className="ping-legend">
          <span>
            <i className="ping-swatch icmp" />
            {t("ping.legend_icmp")}
          </span>
          <span>
            <i className="ping-swatch tcp" />
            {t("ping.legend_tcp")}
          </span>
          <span>
            <i className="ping-swatch lost" />
            {t("ping.legend_lost")}
          </span>
        </div>
      </div>
      <div className="ping-plot">
        <div className="ping-axis" aria-hidden="true">
          <span>{top} ms</span>
          <span>{Math.round(top / 2)} ms</span>
          <span>0</span>
        </div>
        <div className="ping-bars">
          {bars.map((b, i) => {
            const lost = b.outcome === "lost" || b.ms == null;
            const height = lost ? 100 : Math.max(2, Math.min(100, ((b.ms as number) / top) * 100));
            return (
              <div
                key={`${b.atMs}-${i}`}
                className={`ping-bar ${lost ? "lost" : b.method}`}
                style={{ height: `${height}%` }}
                title={lost ? t("ping.no_reply") : `${formatMs(b.ms as number, i18n.language)} ms`}
              />
            );
          })}
        </div>
      </div>
    </div>
  );
}
