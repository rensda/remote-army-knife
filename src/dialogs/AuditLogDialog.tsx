import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { pickNewVaultLocation } from "../lib/vaultFiles";
import { useVault } from "../stores/vault";
import type { AuditEntry, AuditField, AuditFilter } from "../types";
import AuditPolicyDialog from "./AuditPolicyDialog";

/** Field keys with a readable label; others show as they are. */
const KNOWN_FIELDS = new Set([
  "host",
  "port",
  "user",
  "username",
  "name",
  "protocol",
  "folder",
  "parent",
  "credential",
  "auth",
  "icon",
  "color",
  "maxAgeDays",
  "maxEntries",
]);
const SECRET_FIELDS = new Set(["password", "key", "passphrase"]);

/** The words of a changed field that the text filter looks at: its key and its label, never its values. */
function fieldWords(t: TFunction, f: AuditField): string {
  if (SECRET_FIELDS.has(f.field)) return `${f.field} ${t(`audit.secret_${f.field}`)}`;
  if (f.secret) return `${f.field} ${t("audit.secret_other", { field: f.field })}`;
  if (f.field === "notes") return `${f.field} ${t("audit.notes_changed")}`;
  return KNOWN_FIELDS.has(f.field) ? `${f.field} ${t(`audit.field_${f.field}`)}` : f.field;
}

/** Whether `e` matches the text filter (case-insensitive): name, user, action label, changed field names. */
function matchesText(t: TFunction, e: AuditEntry, text: string): boolean {
  const q = text.trim().toLowerCase();
  if (!q) return true;
  const hay = [e.name, e.who, t(`audit.action_${e.action}`), ...e.fields.map((f) => fieldWords(t, f))];
  return hay.some((h) => h.toLowerCase().includes(q));
}

/** One changed field as a line. Secret values are never shown (the core sends none). */
function fieldLine(t: TFunction, f: AuditField): string {
  if (SECRET_FIELDS.has(f.field)) return t(`audit.secret_${f.field}`);
  if (f.secret) return t("audit.secret_other", { field: f.field });
  if (f.field === "notes") return t("audit.notes_changed");
  const label = KNOWN_FIELDS.has(f.field) ? t(`audit.field_${f.field}`) : f.field;
  const none = t("audit.empty_value");
  return t("audit.field_change", { field: label, old: f.old ?? none, new: f.new ?? none });
}

/** First millisecond of the local day `YYYY-MM-DD`, or null. */
function dayStart(v: string): number | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v);
  return m ? new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 0, 0, 0, 0).getTime() : null;
}

/** Last millisecond of the local day `YYYY-MM-DD`, or null. */
function dayEnd(v: string): number | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v);
  return m ? new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59, 999).getTime() : null;
}

/**
 * "Änderungsprotokoll…": who changed what and when, newest first, filtered by user and period,
 * exportable as CSV or JSON. Shows the integrity warning with "Hinweis gesehen" and the
 * limits of what the log can prove. Values of secrets never appear, only "changed".
 */
export default function AuditLogDialog({
  onClose,
  recordId,
  recordName,
}: {
  onClose: () => void;
  /** Only the entries of this record (a session's "Verlauf…"). */
  recordId?: string;
  recordName?: string;
}) {
  const { t, i18n } = useTranslation();
  const warning = useVault((s) => s.status.auditWarning);
  const refresh = useVault((s) => s.refresh);
  const [entries, setEntries] = useState<AuditEntry[] | null>(null);
  const [writers, setWriters] = useState<string[]>([]);
  const [who, setWho] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [policyOpen, setPolicyOpen] = useState(false);
  const [text, setText] = useState("");

  const filter = useCallback((): AuditFilter => {
    const f: AuditFilter = {};
    if (recordId) f.record = recordId;
    if (who) f.who = who;
    const a = dayStart(from);
    if (a !== null) f.fromMs = a;
    const b = dayEnd(to);
    if (b !== null) f.toMs = b;
    return f;
  }, [recordId, who, from, to]);

  // Only the newest request counts: an older answer arriving late (the filter changed
  // meanwhile, e.g. while typing a date) must not replace the list.
  const loadSeq = useRef(0);
  const load = useCallback(async () => {
    const seq = ++loadSeq.current;
    try {
      const list = await api.auditList(filter());
      if (seq === loadSeq.current) setEntries(list);
    } catch (e) {
      if (seq === loadSeq.current) setError(e instanceof ApiError ? e.code : "unknown");
    }
  }, [filter]);

  useEffect(() => {
    void load();
  }, [load]);

  const loadWriters = useCallback(() => {
    api
      .auditWho()
      .then(setWriters)
      .catch(() => {});
  }, []);
  useEffect(loadWriters, [loadWriters]);

  const run = async (fn: () => Promise<void>) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await fn();
    } catch (e) {
      const code = e instanceof ApiError ? e.code : "unknown";
      if (code !== "audit.cancelled") setError(code);
    } finally {
      setBusy(false);
    }
  };

  const exportAs = (format: "csv" | "json") =>
    run(async () => {
      const dest = await pickNewVaultLocation("audit-export", `aenderungsprotokoll.${format}`);
      if (!dest) return;
      await api.auditExport(filter(), format, dest);
      setNotice(t("audit.export_done"));
    });

  const acknowledge = () =>
    run(async () => {
      try {
        await api.auditAcknowledge();
      } finally {
        await refresh().catch(() => {});
      }
      await load();
      loadWriters();
    });

  const rows = (entries ?? []).filter((e) => matchesText(t, e, text));
  const time = (ms: number) => new Date(ms).toLocaleString(i18n.language);

  return (
    <>
      <Modal
        title={recordId ? t("audit.history_title", { name: recordName ?? "" }) : t("audit.title")}
        onClose={policyOpen ? undefined : onClose}
        width={760}
      >
        {warning && (
          <div role="alert" className="audit-warning">
            <p className="warn-text">{t(`audit.warning_${warning.kind}`, { seq: warning.seq })}</p>
            <div className="actions">
              <button onClick={acknowledge} disabled={busy}>
                {t("audit.acknowledge")}
              </button>
            </div>
            <p className="muted small">{t("audit.acknowledge_each")}</p>
          </div>
        )}
        <div className="audit-filters">
          <label className="field">
            <span>{t("audit.text_filter")}</span>
            <input type="search" value={text} onChange={(e) => setText(e.target.value)} />
          </label>
          <label className="field">
            <span>{t("audit.who")}</span>
            <select value={who} onChange={(e) => setWho(e.target.value)}>
              <option value="">{t("audit.who_all")}</option>
              {writers.map((w) => (
                <option key={w} value={w}>
                  {w}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>{t("audit.from")}</span>
            <input type="date" value={from} onChange={(e) => setFrom(e.target.value)} />
          </label>
          <label className="field">
            <span>{t("audit.to")}</span>
            <input type="date" value={to} onChange={(e) => setTo(e.target.value)} />
          </label>
        </div>
        <div className="table-wrap">
          {entries && rows.length === 0 ? (
            <p className="muted">{t("audit.empty")}</p>
          ) : (
            <table className="known-hosts audit-table">
              <thead>
                <tr>
                  <th>{t("audit.col_time")}</th>
                  <th>{t("audit.col_who")}</th>
                  <th>{t("audit.col_action")}</th>
                  <th>{t("audit.col_what")}</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((e) => (
                  <tr key={e.seq} data-testid="audit-row">
                    <td>{time(e.atMs)}</td>
                    <td>{e.who}</td>
                    <td>{t(`audit.action_${e.action}`)}</td>
                    <td>
                      <div>
                        {t(`audit.kind_${e.kind}`)}
                        {e.name ? ` · ${e.name}` : ""}
                      </div>
                      {e.fields.map((f) => (
                        <div key={f.field} className="small muted">
                          {fieldLine(t, f)}
                        </div>
                      ))}
                      {e.note && <div className="small muted">{e.note}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        {error && <p className="error-text">{t(errorKey(error))}</p>}
        {notice && <p role="status">{notice}</p>}
        <div className="actions">
          <button onClick={() => setPolicyOpen(true)} disabled={busy}>
            {t("audit.policy_button")}
          </button>
          <button onClick={() => exportAs("csv")} disabled={busy}>
            {t("audit.export_csv")}
          </button>
          <button onClick={() => exportAs("json")} disabled={busy}>
            {t("audit.export_json")}
          </button>
          <button className="primary" onClick={onClose}>
            {t("common.close")}
          </button>
        </div>
        <p className="muted small">{t("audit.limits")}</p>
      </Modal>
      {policyOpen && (
        <AuditPolicyDialog
          onClose={() => setPolicyOpen(false)}
          onSaved={() => {
            void load();
            loadWriters();
          }}
        />
      )}
    </>
  );
}
