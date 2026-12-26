import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { fingerprintText } from "../lib/dialogText";
import { keepsChange, useVault } from "../stores/vault";
import type { KnownHost } from "../types";

/** List of trusted server keys; removing one makes the next connection ask again. */
export default function KnownHostsDialog({ onClose }: { onClose: () => void }) {
  const { t, i18n } = useTranslation();
  const [hosts, setHosts] = useState<KnownHost[] | null>(null);
  const [confirm, setConfirm] = useState<KnownHost | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = () =>
    api
      .knownHostsList()
      .then(setHosts)
      .catch((e) => setError(e instanceof ApiError ? e.code : "unknown"));

  // Again after a colleague's save was taken over.
  const lastRefresh = useVault((s) => s.lastRefresh);
  useEffect(() => {
    load();
  }, [lastRefresh]);

  const remove = async (h: KnownHost) => {
    setConfirm(null);
    try {
      await useVault.getState().mutate(() => api.knownHostDelete(h.id));
    } catch (e) {
      // a change waiting in the core is shown by the save-problem dialog
      if (!keepsChange(e)) setError(e instanceof ApiError ? e.code : "unknown");
    }
    await load();
  };

  return (
    <Modal title={t("knownhosts.title")} onClose={onClose} width={820}>
      {hosts && hosts.length === 0 && <p className="muted">{t("knownhosts.empty")}</p>}
      {hosts && hosts.length > 0 && (
        <div className="table-wrap">
          <table className="known-hosts">
            <thead>
              <tr>
                <th>{t("knownhosts.host")}</th>
                <th>{t("knownhosts.port")}</th>
                <th>{t("knownhosts.type")}</th>
                <th>{t("knownhosts.algorithm")}</th>
                <th>{t("knownhosts.fingerprint")}</th>
                <th>{t("knownhosts.added")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {hosts.map((h) => (
                <tr key={h.id}>
                  <td>{h.host}</td>
                  <td>{h.port}</td>
                  <td>{h.kind.toUpperCase()}</td>
                  <td className="mono">{h.algorithm}</td>
                  <td className="mono small">{fingerprintText(h.kind, h.fingerprint, t("knownhosts.invalid_fingerprint"))}</td>
                  <td>{h.addedMs ? new Date(h.addedMs).toLocaleDateString(i18n.language) : ""}</td>
                  <td>
                    <button className="danger" onClick={() => setConfirm(h)}>
                      {t("knownhosts.remove")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {confirm && (
        <div className="notice warn" role="alertdialog">
          <span>{t("knownhosts.confirm_remove", { host: confirm.host, port: confirm.port })}</span>
          <button onClick={() => setConfirm(null)}>{t("common.no")}</button>
          <button className="primary danger" onClick={() => remove(confirm)}>
            {t("common.yes")}
          </button>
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
