import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../../api";
import { errorKey } from "../../i18n";
import { isFinished, useTransfers, type TransferRow } from "../../stores/transfers";

const NONE: TransferRow[] = [];

function percent(r: TransferRow): number {
  if (r.state === "done") return 100;
  return r.totalBytes > 0 ? Math.floor((r.doneBytes * 100) / r.totalBytes) : 0;
}

/** Progress list at the bottom of a file tab. */
export default function TransferList({ tabId }: { tabId: string }) {
  const { t } = useTranslation();
  const rows = useTransfers((s) => s.byTab[tabId] ?? NONE);
  const clearFinished = useTransfers((s) => s.clearFinished);
  const [open, setOpen] = useState(true);
  if (rows.length === 0) return null;
  const active = rows.filter((r) => !isFinished(r)).length;

  const status = (r: TransferRow): string => {
    switch (r.state) {
      case "queued":
        return t("files.queued");
      case "running":
        return `${percent(r)}%`;
      case "done":
        return r.skipped ? t("files.done_skipped", { files: r.files, skipped: r.skipped }) : t("files.done", { files: r.files });
      case "failed":
        return t("files.failed", { error: t(errorKey(r.code ?? "unknown")) });
      case "cancelled":
        return t("files.cancelled");
    }
  };

  return (
    <section className="transfers" aria-label={t("files.transfers")}>
      <header>
        <button className="link" aria-expanded={open} onClick={() => setOpen(!open)}>
          {open ? "▾" : "▸"} {t("files.transfers")} ({active}/{rows.length})
        </button>
        <span className="spacer" />
        <button className="link" disabled={active === rows.length} onClick={() => clearFinished(tabId)}>
          {t("files.clear_finished")}
        </button>
      </header>
      {open && (
        <ul>
          {rows.map((r) => (
            <li key={r.id} className={`transfer ${r.state}`} title={r.file || r.label}>
              <span className="transfer-dir" aria-hidden="true">
                {r.direction === "up" ? "↑" : "↓"}
              </span>
              <span className="transfer-label">{r.label}</span>
              <span className="transfer-bar" aria-hidden="true">
                <span style={{ width: `${percent(r)}%` }} />
              </span>
              <span className="transfer-status">{status(r)}</span>
              {r.state === "failed" && r.file && <span className="transfer-file muted">{r.file}</span>}
              {!isFinished(r) && (
                <button
                  className="tab-close"
                  aria-label={t("files.cancel_transfer")}
                  title={t("files.cancel_transfer")}
                  onClick={() => api.filesCancel(tabId, r.id).catch(() => {})}
                >
                  ✕
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
