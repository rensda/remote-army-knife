import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import { errorKey } from "../i18n";
import { pickNewVaultLocation } from "../lib/vaultFiles";
import { useVault } from "../stores/vault";
import Modal from "./Modal";

/**
 * Shown when a save could not reach the file: changed elsewhere (`conflict`) or gone,
 * e.g. USB stick unplugged (`missing`). Unsaved changes stay in memory meanwhile.
 */
export default function ConflictDialog() {
  const { t } = useTranslation();
  const { saveProblem, setSaveProblem, refresh } = useVault();
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  if (!saveProblem) return null;

  const close = () => {
    setPassword("");
    setError(null);
    setCopied(false);
    setSaveProblem(null);
  };

  const run = async (fn: () => Promise<void>) => {
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof ApiError ? e.code : "unknown");
    }
  };

  const reload = () =>
    run(async () => {
      await api.vaultReload(password);
      close();
      await refresh();
    });

  const retry = () =>
    run(async () => {
      await api.vaultSave();
      close();
      await refresh();
    });

  const saveCopy = () =>
    run(async () => {
      const dest = await pickNewVaultLocation("connections-copy.rmvault");
      if (!dest) return;
      await api.vaultSaveAsCopy(dest);
      setCopied(true);
    });

  const missing = saveProblem === "missing";

  return (
    <Modal title={missing ? t("conflict.missing_title") : t("conflict.title")} onClose={close}>
      <p>{missing ? t("conflict.missing_text") : t("conflict.text")}</p>
      {!missing && (
        <label className="field">
          <span>{t("conflict.password")}</span>
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
      )}
      {copied && <p className="muted">{t("export.done")}</p>}
      {error && <p className="error-text">{t(errorKey(error))}</p>}
      <div className="actions">
        <button onClick={close}>{t("common.close")}</button>
        <button onClick={saveCopy}>{t("conflict.save_copy")}</button>
        {missing ? (
          <button className="primary" onClick={retry}>
            {t("conflict.retry")}
          </button>
        ) : (
          <button className="primary" onClick={reload} disabled={!password}>
            {t("conflict.reload")}
          </button>
        )}
      </div>
    </Modal>
  );
}
