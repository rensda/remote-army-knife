import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError, type RolledBackInfo } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { useVault } from "../stores/vault";

/**
 * The vault file is older than the newest state this PC saw (`vault.rolled_back` while the
 * vault is open: save, reload, re-open or the background poll). The newer state stays in
 * memory. "Meinen Stand zurückschreiben" writes it above the mark; "Später entscheiden"
 * closes the dialog, saving stays blocked and the status bar says so until it is written back.
 */
export default function RolledBackDialog() {
  const { t } = useTranslation();
  const answer = useVault((s) => s.answer);
  const dismissProblem = useVault((s) => s.dismissProblem);
  const rollback = useVault((s) => s.rollback);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const writeBack = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await answer(() => api.vaultWriteBack());
    } catch (e) {
      setError(e instanceof ApiError ? e.code : "unknown");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={t("rollback.title")} onClose={dismissProblem}>
      <p>{t("rollback.text", { file: rollback?.file ?? "?", mark: rollback?.mark ?? "?" })}</p>
      {error && <p className="error-text">{t(errorKey(error))}</p>}
      <div className="actions">
        {/* the safe answer has the focus: an Enter typed for something else never writes back */}
        <button onClick={dismissProblem} autoFocus>
          {t("rollback.later")}
        </button>
        <button className="primary" onClick={writeBack} disabled={busy}>
          {t("rollback.write_back")}
        </button>
      </div>
    </Modal>
  );
}

interface OpenProps {
  info: RolledBackInfo;
  /** Same key: open the older file and adopt it (the core asks once more, natively). */
  onAccept: () => Promise<void>;
  onCancel: () => void;
  /** Other key, locked open screen only: forget the stored state (the core warns natively). */
  onForget?: () => Promise<void>;
  error?: string | null;
}

/**
 * `vault.rolled_back` when opening, nothing in memory yet. The same key may be adopted after
 * a second confirmation by the core; another key (an earlier master password) is never opened.
 */
export function RolledBackOpenDialog({ info, onAccept, onCancel, onForget, error }: OpenProps) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const run = async (fn: () => Promise<void>) => {
    if (busy) return;
    setBusy(true);
    try {
      await fn();
    } finally {
      setBusy(false);
    }
  };

  if (info.otherKey) {
    return (
      <Modal title={t("rollback.title")} onClose={onCancel}>
        <p>{t("rollback.other_key")}</p>
        {onForget && <p className="warn-text">{t("rollback.forget_warning")}</p>}
        {error && <p className="error-text">{t(errorKey(error))}</p>}
        <div className="actions">
          <button onClick={onCancel} autoFocus>
            {t("common.close")}
          </button>
          {onForget && (
            <button onClick={() => run(onForget)} disabled={busy}>
              {t("rollback.forget")}
            </button>
          )}
        </div>
      </Modal>
    );
  }

  return (
    <Modal title={t("rollback.title")} onClose={onCancel}>
      <p>{t("rollback.text", { file: info.file, mark: info.mark })}</p>
      {error && <p className="error-text">{t(errorKey(error))}</p>}
      <div className="actions">
        <button onClick={onCancel} autoFocus>
          {t("common.cancel")}
        </button>
        <button onClick={() => run(onAccept)} disabled={busy}>
          {t("rollback.accept")}
        </button>
      </div>
    </Modal>
  );
}
