import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import type { AuditPolicy } from "../types";

/** The number in `text` if it is a whole number of at least `min`, else null. */
function whole(text: string, min: number): number | null {
  if (!/^\d+$/.test(text.trim())) return null;
  const n = Number(text);
  return Number.isSafeInteger(n) && n >= min ? n : null;
}

/**
 * Retention of the change log: how many days and how many entries are kept. The core enforces
 * the minimums and asks natively before it lowers a limit; "Abbrechen" there comes back as
 * `audit.cancelled`, which is a quiet cancel here.
 */
export default function AuditPolicyDialog({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const { t, i18n } = useTranslation();
  const [policy, setPolicy] = useState<AuditPolicy | null>(null);
  const [days, setDays] = useState("");
  const [entries, setEntries] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    api
      .auditPolicyGet()
      .then((p) => {
        if (!alive) return;
        setPolicy(p);
        setDays(String(p.maxAgeDays));
        setEntries(String(p.maxEntries));
      })
      .catch((e) => alive && setError(e instanceof ApiError ? e.code : "unknown"));
    return () => {
      alive = false;
    };
  }, []);

  const d = policy ? whole(days, policy.minAgeDays) : null;
  const n = policy ? whole(entries, policy.minEntries) : null;

  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (d === null || n === null || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.auditPolicySet(d, n);
      onSaved();
      onClose();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "unknown";
      if (code !== "audit.cancelled") setError(code);
    } finally {
      setBusy(false);
    }
  };

  const modified =
    policy && policy.modifiedBy
      ? t("audit.policy_modified", {
          who: policy.modifiedBy,
          time: new Date(policy.modifiedMs).toLocaleString(i18n.language),
        })
      : null;

  return (
    <Modal title={t("audit.policy_title")} onClose={busy ? undefined : onClose}>
      <form onSubmit={save} className="dialog-form">
        <div className="form-group">
          <label className="field">
            <span>{t("audit.policy_days")}</span>
            <input type="number" value={days} min={policy?.minAgeDays} onChange={(e) => setDays(e.target.value)} disabled={!policy} />
          </label>
          <label className="field">
            <span>{t("audit.policy_entries")}</span>
            <input
              type="number"
              value={entries}
              min={policy?.minEntries}
              onChange={(e) => setEntries(e.target.value)}
              disabled={!policy}
            />
          </label>
          {policy && (
            <p className="muted small">
              {t("audit.policy_hint", { days: policy.minAgeDays, entries: policy.minEntries })}
            </p>
          )}
          {modified && <p className="muted small">{modified}</p>}
          {error && <p className="error-text">{t(errorKey(error))}</p>}
        </div>
        <div className="actions">
          <button type="button" onClick={onClose} disabled={busy}>
            {t("common.cancel")}
          </button>
          <button type="submit" className="primary" disabled={busy || d === null || n === null}>
            {t("common.save")}
          </button>
        </div>
      </form>
    </Modal>
  );
}
