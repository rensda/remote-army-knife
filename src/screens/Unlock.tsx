import { useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import { errorKey } from "../i18n";
import { useVault } from "../stores/vault";
import { masterPasswordOk } from "../lib/passwordStrength";
import { pickExistingVault, vaultName } from "../lib/vaultFiles";
import type { OpenResult } from "../types";

interface Props {
  vaultPath: string;
  recent: string[];
  /** Copy with changes the last lock could not save. */
  recovery?: string | null;
  onUnlocked: (result: OpenResult) => void;
  onSelectVault: (path: string) => void;
  onCreateNew: () => void;
}

export default function Unlock({ vaultPath, recent, recovery, onUnlocked, onSelectVault, onCreateNew }: Props) {
  const { t } = useTranslation();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const field = useRef<HTMLInputElement>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!password || busy) return;
    setBusy(true);
    setError(null);
    try {
      const result = await api.vaultOpen(vaultPath, password);
      // Judged here and only the verdict leaves this component.
      useVault.setState({ weakPassword: !masterPasswordOk(password) });
      setPassword("");
      onUnlocked(result);
    } catch (err) {
      setError(err instanceof ApiError ? err.code : "unknown");
      setPassword("");
      field.current?.focus();
    } finally {
      setBusy(false);
    }
  };

  const openOther = async () => {
    const p = await pickExistingVault();
    if (p) onSelectVault(p);
  };

  const others = recent.filter((p) => p !== vaultPath);

  const dismissRecovery = async () => {
    await api.vaultRecoveryDismiss().catch(() => {});
    useVault.setState((v) => ({ status: { ...v.status, recovery: null } }));
  };

  return (
    <form className="screen-card" onSubmit={submit}>
      <h1>{t("unlock.title")}</h1>
      <div className="vault-name">
        <strong>{vaultName(vaultPath)}</strong>
        <div className="muted path">{vaultPath}</div>
      </div>
      {recovery && (
        <div className="warn-text">
          <p>{t("unlock.recovery", { path: recovery })}</p>
          <button type="button" onClick={dismissRecovery}>
            {t("unlock.recovery_dismiss")}
          </button>
        </div>
      )}

      <label className="field">
        <span>{t("unlock.password")}</span>
        <input
          ref={field}
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          disabled={busy}
          autoFocus
        />
      </label>
      {error && <p className="error-text">{t(errorKey(error))}</p>}

      <div className="actions">
        <button type="submit" className="primary" disabled={!password || busy}>
          {busy ? t("unlock.unlocking") : t("unlock.unlock")}
        </button>
      </div>

      {others.length > 0 && (
        <div className="recent">
          <div className="muted">{t("unlock.recent")}</div>
          <ul>
            {others.map((p) => (
              <li key={p}>
                <button type="button" className="link" onClick={() => onSelectVault(p)} title={p}>
                  {vaultName(p)}
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="actions secondary">
        <button type="button" onClick={openOther}>
          {t("unlock.other")}
        </button>
        <button type="button" onClick={onCreateNew}>
          {t("unlock.new")}
        </button>
      </div>
    </form>
  );
}
