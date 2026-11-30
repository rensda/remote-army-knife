import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import PasswordStrength from "../components/PasswordStrength";
import { masterPasswordOk } from "../lib/passwordStrength";
import { errorKey } from "../i18n";
import { pickNewVaultLocation } from "../lib/vaultFiles";
import type { VaultStatus } from "../types";

interface Props {
  initialPath?: string;
  onCreated: (status: VaultStatus) => void;
  onCancel: () => void;
}

export default function CreateVault({ initialPath = "", onCreated, onCancel }: Props) {
  const { t } = useTranslation();
  const [path, setPath] = useState(initialPath);
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const mismatch = repeat.length > 0 && password !== repeat;
  const canCreate = !!path && masterPasswordOk(password) && password === repeat && ack && !busy;

  const choose = async () => {
    const p = await pickNewVaultLocation("create");
    if (p) setPath(p);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!canCreate) return;
    setBusy(true);
    setError(null);
    try {
      const status = await api.vaultCreate(path, password);
      setPassword("");
      setRepeat("");
      onCreated(status);
    } catch (err) {
      setError(err instanceof ApiError ? err.code : "unknown");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="screen-card" onSubmit={submit}>
      <h1>{t("create.title")}</h1>

      <label className="field">
        <span>{t("create.location")}</span>
        <div className="row">
          <input value={path} readOnly aria-label={t("create.location")} />
          <button type="button" onClick={choose}>
            {t("create.choose")}
          </button>
        </div>
      </label>

      <label className="field">
        <span>{t("create.password")}</span>
        <input
          type="password"
          autoComplete="new-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoFocus
        />
      </label>
      <PasswordStrength password={password} />

      <label className="field">
        <span>{t("create.repeat")}</span>
        <input
          type="password"
          autoComplete="new-password"
          value={repeat}
          onChange={(e) => setRepeat(e.target.value)}
        />
      </label>
      {mismatch && <p className="error-text">{t("create.mismatch")}</p>}

      <label className="check">
        <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
        <span>{t("create.no_recovery_ack")}</span>
      </label>

      {error && <p className="error-text">{t(errorKey(error))}</p>}

      <div className="actions">
        <button type="button" onClick={onCancel}>
          {t("common.cancel")}
        </button>
        <button type="submit" className="primary" disabled={!canCreate}>
          {busy ? t("create.creating") : t("create.create")}
        </button>
      </div>
    </form>
  );
}
