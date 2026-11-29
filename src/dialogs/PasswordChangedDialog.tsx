import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { useVault } from "../stores/vault";

/**
 * A colleague changed the master password (`vault.password_changed` or the background
 * refresh). Nothing is saved until the new password is entered; changes stay in memory.
 */
export default function PasswordChangedDialog() {
  const { t } = useTranslation();
  const answer = useVault((s) => s.answer);
  const setSaveProblem = useVault((s) => s.setSaveProblem);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!password || busy) return;
    setBusy(true);
    setError(null);
    try {
      await answer(() => api.vaultReopen(password));
    } catch (err) {
      setError(err instanceof ApiError ? err.code : "unknown");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={t("team.password_title")} onClose={() => setSaveProblem(null)}>
      <form onSubmit={submit} className="dialog-form">
        <p>{t("team.password_text")}</p>
        <label className="field">
          <span>{t("team.password_new")}</span>
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus />
        </label>
        {error && <p className="error-text">{t(errorKey(error))}</p>}
        <div className="actions">
          <button type="button" onClick={() => setSaveProblem(null)}>
            {t("common.close")}
          </button>
          <button type="submit" className="primary" disabled={!password || busy}>
            {t("team.password_continue")}
          </button>
        </div>
      </form>
    </Modal>
  );
}
