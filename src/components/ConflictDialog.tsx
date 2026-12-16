import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import MergeConflictDialog from "../dialogs/MergeConflictDialog";
import Format4Dialog from "../dialogs/Format4Dialog";
import PasswordChangedDialog from "../dialogs/PasswordChangedDialog";
import RolledBackDialog from "../dialogs/RolledBackDialog";
import TeamUpgradeDialog from "../dialogs/TeamUpgradeDialog";
import { errorKey } from "../i18n";
import { pickNewVaultLocation } from "../lib/vaultFiles";
import { useVault, type SaveProblem } from "../stores/vault";
import Modal from "./Modal";

/** The save-problem dialog: the one that fits why the last save is still waiting. */
export default function ConflictDialog() {
  const saveProblem = useVault((s) => s.saveProblem);
  switch (saveProblem) {
    case null:
      return null;
    case "merge":
      return <MergeConflictDialog />;
    case "upgrade":
      return <TeamUpgradeDialog />;
    case "format4":
      return <Format4Dialog />;
    case "format5":
      return <Format4Dialog version={5} />;
    case "password":
      return <PasswordChangedDialog />;
    case "rolledBack":
      return <RolledBackDialog />;
    default:
      return <FileProblemDialog problem={saveProblem} />;
  }
}

/**
 * The file could not be written: changed elsewhere by an older version (`conflict`), gone,
 * e.g. USB stick unplugged (`missing`), or a colleague is writing it right now (`busy`).
 * Unsaved changes stay in memory meanwhile.
 */
function FileProblemDialog({
  problem,
}: {
  problem: Exclude<SaveProblem, "merge" | "upgrade" | "format4" | "format5" | "password" | "rolledBack" | null>;
}) {
  const { t } = useTranslation();
  const { problemWho, dismissProblem, answer } = useVault();
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  /** Without an answer (the change waits; the status bar offers to save it), or after reload. */
  const close = () => {
    setPassword("");
    setError(null);
    setCopied(false);
    dismissProblem();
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
    });

  // Saves the change waiting in memory again; still busy → this dialog names the new holder.
  const retry = () =>
    run(async () => {
      await answer(() => api.vaultSave());
    });

  const saveCopy = () =>
    run(async () => {
      const dest = await pickNewVaultLocation("copy", "connections-copy.rmvault");
      if (!dest) return;
      await api.vaultSaveAsCopy(dest);
      setCopied(true);
    });

  if (problem === "busy") {
    return (
      <Modal title={t("conflict.busy_title")} onClose={close}>
        <p>{t("conflict.busy_text", { who: problemWho ?? "?" })}</p>
        {error && <p className="error-text">{t(errorKey(error))}</p>}
        <div className="actions">
          <button onClick={close}>{t("common.close")}</button>
          <button className="primary" onClick={retry} autoFocus>
            {t("conflict.retry")}
          </button>
        </div>
      </Modal>
    );
  }

  const missing = problem === "missing";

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
