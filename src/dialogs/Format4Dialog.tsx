import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { useVault } from "../stores/vault";

/**
 * The first save of a team vault below format 4 (`vault.format4_question`). Yes: the vault is
 * written in format 4 (RAK 1.5; colleagues with 1.4 or older cannot open it). No or later:
 * nothing is written, the change waits in memory (`status.unsaved`) and the next save asks
 * again; a version-3 file is never written by 1.5. `version` 5: the same save also adds a
 * serial or Hyper-V session, so the file becomes format 5 (RAK 1.6; colleagues with 1.5 or older
 * cannot open it).
 */
export default function Format4Dialog({ version = 4 }: { version?: 4 | 5 }) {
  const { t } = useTranslation();
  const answer = useVault((s) => s.answer);
  const dismissProblem = useVault((s) => s.dismissProblem);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reply = async (accept: boolean) => {
    setBusy(true);
    setError(null);
    try {
      await answer(() => api.vaultFormat4Upgrade(accept));
    } catch (e) {
      setError(e instanceof ApiError ? e.code : "unknown");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={t("format4.title")} onClose={dismissProblem}>
      <p>{t(version === 5 ? "format4.text_v5" : "format4.text")}</p>
      <p className="muted small">{t("format4.hint")}</p>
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
