import { useEffect, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { dialogText } from "../lib/dialogText";
import { utcText } from "../lib/utcText";
import { useVault } from "../stores/vault";
import type { BackupInfo } from "../types";

/**
 * "Aus Sicherung wiederherstellen…" (unlocked vault only). 1: the backup's own master
 * password. 2: the core opens the file dialog and returns what the backup holds. 3: the
 * user confirms, then the core asks once more natively and replaces the vault's content.
 * Any way out without confirming (Abbrechen, Esc) drops the pick in the core.
 */
export default function RestoreBackupDialog({ onClose }: { onClose: () => void }) {
  const { t, i18n } = useTranslation();
  const [password, setPassword] = useState("");
  const [info, setInfo] = useState<BackupInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // The pick in the core is settled: confirmed, or already dropped. Otherwise leaving the
  // dialog in any way (also unmounted by a lock) drops it.
  const settled = useRef(false);
  useEffect(
    () => () => {
      if (!settled.current) api.vaultRestoreCancel().catch(() => {});
    },
    [],
  );

  const dismiss = () => {
    if (busy) return; // the confirmation is in flight
    setPassword("");
    settled.current = true;
    api.vaultRestoreCancel().catch(() => {});
    onClose();
  };

  const pick = async (e: FormEvent) => {
    e.preventDefault();
    if (!password || busy) return;
    setBusy(true);
    setError(null);
    try {
      // null: the file dialog was cancelled, the password stays for another try
      const picked = await api.vaultRestorePick(password);
      if (picked) {
        setInfo(picked);
        setPassword("");
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.code : "unknown");
      setPassword("");
    } finally {
      setBusy(false);
    }
  };

  const confirm = async () => {
    if (!info || busy) return;
    setBusy(true);
    setError(null);
    try {
      // false: the native confirmation was declined; the pick stays
      if (await api.vaultRestoreConfirm(info.revision)) {
        settled.current = true;
        await useVault.getState().refresh().catch(() => {});
        onClose();
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.code : "unknown");
    } finally {
      setBusy(false);
    }
  };

  if (info) {
    const when = info.savedAtMs === null ? t("restore.unknown") : `${new Date(info.savedAtMs).toLocaleString(i18n.language)} (${utcText(info.savedAtMs)})`;
    return (
      <Modal title={t("restore.title")} onClose={dismiss}>
        <ul>
          <li>{t("restore.revision", { revision: info.revision })}</li>
          <li>{t("restore.saved", { time: when })}</li>
          <li>{t("restore.by", { by: info.by == null ? t("restore.unknown") : dialogText(info.by) })}</li>
          <li>{t("restore.sessions", { count: info.sessions })}</li>
        </ul>
        {error && <p className="error-text">{t(errorKey(error))}</p>}
        <div className="actions">
          <button onClick={dismiss} disabled={busy}>
            {t("common.cancel")}
          </button>
          <button className="primary" onClick={confirm} disabled={busy} autoFocus>
            {t("restore.confirm")}
          </button>
        </div>
      </Modal>
    );
  }

  return (
    <Modal title={t("restore.title")} onClose={dismiss}>
      <form onSubmit={pick} className="dialog-form">
        <div className="form-group">
          <p>{t("restore.intro")}</p>
          <label className="field">
            <span>{t("restore.password")}</span>
            <input
              type="password"
              autoComplete="off"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoFocus
            />
          </label>
          {error && <p className="error-text">{t(errorKey(error))}</p>}
        </div>
        <div className="actions">
          <button type="button" onClick={dismiss}>
            {t("common.cancel")}
          </button>
          <button type="submit" className="primary" disabled={!password || busy}>
            {t("restore.choose")}
          </button>
        </div>
      </form>
    </Modal>
  );
}
