import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import Modal from "../components/Modal";
import { api, ApiError } from "../api";
import { errorKey } from "../i18n";
import { applyCheckResult, useUpdate } from "../stores/update";
import type { UpdateCheck } from "../types";

/** Linux release files: their hash is checked with sha256sum, not Get-FileHash. */
const LINUX_FILE = /\.(AppImage|deb)$/i;

/**
 * The release date as the signed manifest gives it ("YYYY-MM-DD", a calendar day without a
 * time zone), shown as that same day. `new Date("2026-12-15")` would be UTC midnight, which
 * is the day before in every time zone west of UTC. Anything else is parsed as a timestamp.
 */
export function releasedText(released: string | null | undefined, locale: string): string {
  if (!released) return "";
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(released);
  const date = m ? new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3])) : new Date(released);
  return Number.isNaN(date.getTime()) ? released : date.toLocaleDateString(locale);
}

type Phase = { kind: "checking" } | { kind: "result"; check: UpdateCheck } | { kind: "failed" };

/**
 * Manual update check. With `initial` (the start check's `update-available` payload) it opens
 * directly on that result and asks GitHub nothing. The notes come from the signed manifest and
 * are shown as plain text only.
 */
export default function UpdateDialog({ initial, onClose }: { initial?: UpdateCheck; onClose: () => void }) {
  const { t, i18n } = useTranslation();
  const [phase, setPhase] = useState<Phase>(initial ? { kind: "result", check: initial } : { kind: "checking" });
  const [installing, setInstalling] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const progress = useUpdate((s) => s.progress);

  const check = useCallback(() => {
    setPhase({ kind: "checking" });
    setError(null);
    let alive = true;
    api
      .updateCheck(true)
      .then((c) => {
        applyCheckResult(c);
        if (alive) setPhase({ kind: "result", check: c });
      })
      .catch(() => alive && setPhase({ kind: "failed" }));
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    if (initial) return;
    return check();
  }, [initial, check]);

  const install = async () => {
    setError(null);
    useUpdate.setState({ progress: null });
    setInstalling(true);
    try {
      await api.updateInstall();
    } catch (e) {
      // "cancelled" is also the answer "no" in the native question: back to the offer, silently.
      if (e instanceof ApiError && e.code === "update.cancelled") {
        // back to the offer, silently
      } else if (e instanceof ApiError && e.code === "update.not_checked") {
        // The core forgot the verified result: check once more instead of showing an error.
        check();
      } else {
        setError(e instanceof ApiError ? e.code : "unknown");
      }
    } finally {
      setInstalling(false);
    }
  };

  const cancel = () => api.updateCancel().catch(() => {});
  const total = progress?.total ?? 0;
  const known = progress !== null && total > 0;
  const percent = known ? Math.min(100, Math.floor((progress.received / total) * 100)) : 0;
  const mb = new Intl.NumberFormat(i18n.language, { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  const toMb = (bytes: number) => mb.format(bytes / 1048576);

  let body;
  let actions;
  if (phase.kind === "checking") {
    body = <p>{t("update.checking")}</p>;
    actions = <button onClick={onClose}>{t("common.close")}</button>;
  } else if (phase.kind === "failed" || phase.check.status === "error" || phase.check.status === "invalid") {
    const invalid = phase.kind === "result" && phase.check.status === "invalid";
    body = <p role="alert">{t(invalid ? "update.invalid" : "update.error")}</p>;
    actions = (
      <>
        <button onClick={onClose}>{t("common.close")}</button>
        <button className="primary" onClick={check}>
          {t("update.retry")}
        </button>
      </>
    );
  } else if (phase.check.status === "upToDate") {
    body = <p>{t("update.up_to_date", { version: phase.check.current })}</p>;
    actions = (
      <button className="primary" onClick={onClose} autoFocus>
        {t("common.close")}
      </button>
    );
  } else {
    const c = phase.check;
    const dateText = releasedText(c.released, i18n.language);
    body = (
      <>
        <p>
          <strong>{t("update.available", { version: c.version ?? "", date: dateText })}</strong>
        </p>
        {c.notes && (
          <>
            <h3>{t("update.notes")}</h3>
            <pre className="update-notes selectable">{c.notes}</pre>
          </>
        )}
        {c.action === "link" && c.file && (
          <>
            <p>{t("update.file_for_this_pc", { name: c.file.name })}</p>
            <p className="selectable" style={{ fontFamily: "monospace", wordBreak: "break-all" }}>
              {t("update.file_sha256", { hash: c.file.sha256 })}
            </p>
            <p className="muted small">
              {t(LINUX_FILE.test(c.file.name) ? "update.file_compare_sha256sum" : "update.file_compare")}
            </p>
          </>
        )}
        {installing &&
          (known ? (
            <>
              <progress max={100} value={percent} aria-label={t("update.downloading", { percent })} />
              <p>{t("update.downloading", { percent })}</p>
              <p className="muted small">
                {t("update.downloading_mb", { received: toMb(progress.received), total: toMb(total) })}
              </p>
            </>
          ) : (
            <>
              <progress aria-label={t("update.downloading_unknown")} />
              <p>{t("update.downloading_unknown")}</p>
            </>
          ))}
        {error && <p role="alert" className="error">{t(errorKey(error))}</p>}
      </>
    );
    actions = installing ? (
      <button onClick={cancel}>{t("update.cancel")}</button>
    ) : (
      <>
        <button
          onClick={() => {
            applyCheckResult(null);
            onClose();
          }}
        >
          {t("update.later")}
        </button>
        {initial && <button onClick={check}>{t("update.check_again")}</button>}
        {c.action === "install" ? (
          <button className="primary" onClick={install}>
            {t("update.install")}
          </button>
        ) : (
          <button className="primary" onClick={() => api.updateOpenPage().catch(() => {})}>
            {t("update.open_page")}
          </button>
        )}
      </>
    );
  }

  return (
    <Modal title={t("update.title")} onClose={installing ? undefined : onClose}>
      {body}
      <div className="actions">{actions}</div>
    </Modal>
  );
}
