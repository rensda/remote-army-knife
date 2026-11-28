import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import { errorKey } from "../i18n";
import { pickNewVaultLocation } from "../lib/vaultFiles";
import { useVault } from "../stores/vault";
import Modal from "./Modal";

/** Shown whenever a save hit `vault.conflict`. */
export default function ConflictDialog() {
  const { t } = useTranslation();
  const { conflict, setConflict, refresh } = useVault();
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  if (!conflict) return null;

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
      setPassword("");
      setConflict(false);
      await refresh();
    });

  const saveCopy = () =>
    run(async () => {
      const dest = await pickNewVaultLocation("connections-copy.rmvault");
      if (!dest) return;
      await api.vaultSaveAsCopy(dest);
      setCopied(true);
    });

  return (
    <Modal title={t("conflict.title")}>
      <p>{t("conflict.text")}</p>
      <label className="field">
        <span>{t("conflict.password")}</span>
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
      </label>
      {copied && <p className="muted">{t("export.done")}</p>}
      {error && <p className="error-text">{t(errorKey(error))}</p>}
      <div className="actions">
        <button onClick={saveCopy}>{t("conflict.save_copy")}</button>
        <button className="primary" onClick={reload} disabled={!password}>
          {t("conflict.reload")}
        </button>
      </div>
    </Modal>
  );
}
