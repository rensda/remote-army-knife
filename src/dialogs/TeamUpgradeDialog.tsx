import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { useVault } from "../stores/vault";

/**
 * The first save of a vault without team format (`vault.upgrade_question`). Yes: format
 * version 3, merging saves, personal favorites. No: this change is saved as in 1.1 and the
 * question comes back the next time the vault is opened. Later: the change waits in memory
 * and the next save asks again.
 */
export default function TeamUpgradeDialog() {
  const { t } = useTranslation();
  const answer = useVault((s) => s.answer);
  const dismissProblem = useVault((s) => s.dismissProblem);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reply = async (accept: boolean) => {
    setBusy(true);
    setError(null);
    try {
      await answer(() => api.vaultTeamUpgrade(accept));
    } catch (e) {
      setError(e instanceof ApiError ? e.code : "unknown");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={t("team.upgrade_title")} onClose={dismissProblem}>
      <p>{t("team.upgrade_text")}</p>
      <p className="muted small">{t("team.upgrade_hint")}</p>
      {error && <p className="error-text">{t(errorKey(error))}</p>}
      <div className="actions">
        {/* the safe answer has the focus: an Enter typed for something else never converts the vault */}
        <button onClick={dismissProblem} disabled={busy} autoFocus>
          {t("team.upgrade_later")}
        </button>
        <button onClick={() => reply(false)} disabled={busy}>
          {t("common.no")}
        </button>
        <button className="primary" onClick={() => reply(true)} disabled={busy}>
          {t("common.yes")}
        </button>
      </div>
    </Modal>
  );
}
