import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { useVault } from "../stores/vault";
import type { ChangeEntry } from "../types";

/** The change log (names of changed fields only); with a sessionId only that session's history. */
export default function ChangeLogDialog({ sessionId, onClose }: { sessionId?: string; onClose: () => void }) {
  const { t, i18n } = useTranslation();
  const [entries, setEntries] = useState<ChangeEntry[] | null>(null);
  const [filter, setFilter] = useState("");
  const [error, setError] = useState<string | null>(null);

  const lastRefresh = useVault((s) => s.lastRefresh);
  // Only team vaults keep a change log.
  const personal = useVault((s) => s.status.team === false);
  useEffect(() => {
    api
      .changesList()
      .then(setEntries)
      .catch((e) => setError(e instanceof ApiError ? e.code : "unknown"));
  }, [lastRefresh]);

  // an unknown key is shown as the key itself
  const fieldLabel = (k: string) => t(`changelog.field.${k}`, { defaultValue: k });
  const fieldsText = (e: ChangeEntry) => e.fields.map(fieldLabel).join(", ");

  const needle = filter.trim().toLowerCase();
  const shown = (entries ?? [])
    .filter((e) => !sessionId || e.recordId === sessionId)
    .filter(
      (e) =>
        !needle ||
        [e.name, e.who, fieldsText(e)].some((s) => s.toLowerCase().includes(needle)),
    );

  return (
    <Modal title={t("changelog.title")} onClose={onClose} width={860}>
      {entries && entries.length > 0 && (
        <input
          type="text"
          aria-label={t("changelog.filter")}
          placeholder={t("changelog.filter")}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
      )}
      {entries && entries.length === 0 && <p className="muted">{t(personal ? "changelog.team_only" : "changelog.empty")}</p>}
      {shown.length > 0 && (
        <div className="table-wrap">
          <table className="known-hosts">
            <thead>
              <tr>
                <th>{t("changelog.time")}</th>
                <th>{t("changelog.who")}</th>
                <th>{t("changelog.action")}</th>
                <th>{t("changelog.entry")}</th>
                <th>{t("changelog.fields")}</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((e) => (
                <tr key={e.id}>
                  <td>{new Date(e.atMs).toLocaleString(i18n.language)}</td>
                  <td>{e.who}</td>
                  <td>{t(`changelog.actions.${e.action}`, { defaultValue: e.action })}</td>
                  <td>
                    {e.record !== "session" && <span className="muted">{t(`changelog.records.${e.record}`, { defaultValue: e.record })}: </span>}
                    {e.name}
                  </td>
                  <td>{fieldsText(e)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {error && <p className="error-text">{t(errorKey(error))}</p>}
      <div className="actions">
        <button className="primary" onClick={onClose}>
          {t("common.close")}
        </button>
      </div>
    </Modal>
  );
}
