import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../../api";
import { errorKey } from "../../i18n";
import { visibleText } from "../../lib/dialogText";
import { isFinished, useTransfers, type TransferRow } from "../../stores/transfers";

const NONE: TransferRow[] = [];

/** The text of this error has the names in it: beside it there may be no room for them. */
const NAMES_FILES = "files.both_kept";

/** So many of the links an upload left out are named in its row; the tooltip has more. */
const LINKS_SHOWN = 3;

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
        return t("files.failed", { error: t(errorKey(r.code ?? "unknown"), { names: visibleText(r.file) }) });
      case "cancelled":
        return t("files.cancelled");
    }
  };

  const linksOut = (r: TransferRow): string => {
    const names = (r.linkNames ?? []).slice(0, LINKS_SHOWN);
    const more = (r.linksOut ?? 0) - names.length;
    // The mark keeps the count behind a name in Hebrew or Arabic.
    return t("files.links_out", { names: names.map(visibleText).join(", ") + (more > 0 ? `\u200E (+${more})` : "") });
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
            <li key={r.id} className={`transfer ${r.state}`} title={visibleText(r.file || r.label)}>
              <span className="transfer-dir" aria-hidden="true">
                {r.direction === "up" ? "↑" : "↓"}
              </span>
              <span className="transfer-label">{visibleText(r.label)}</span>
              <span className="transfer-bar" aria-hidden="true">
                <span style={{ width: `${percent(r)}%` }} />
              </span>
              <span className="transfer-status">{status(r)}</span>
              {r.state === "failed" && r.file && r.code !== NAMES_FILES && (
                <span className="transfer-file muted">{visibleText(r.file)}</span>
              )}
              {!!r.linksOut && (
                <span className="transfer-note muted" title={r.linkNames?.map(visibleText).join("\n")}>
                  {linksOut(r)}
                </span>
              )}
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
