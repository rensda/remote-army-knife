import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import { Switch } from "../components/Switch";
import { errorKey } from "../i18n";
import { biometricName } from "../lib/biometric";
import type { BiometricStatus } from "../types";

/**
 * Windows Hello / Touch ID for the open vault on this computer (spec 21), in the Settings.
 * Acts at once, apart from the dialog's Save: turning it on asks for the master password
 * (checked by the core) and the system prompt; turning it off needs neither. Hidden where the
 * system has no such method.
 */
export default function BiometricSetting() {
  const { t, i18n } = useTranslation();
  const [status, setStatus] = useState<BiometricStatus | null>(null);
  /** The password form is open (the switch was turned on). */
  const [asking, setAsking] = useState(false);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    api
      .biometricStatus(null)
      .then((s) => current && setStatus(s))
      .catch(() => {});
    return () => {
      current = false;
    };
  }, []);

  if (!status?.method) return null;
  const method = status.method;
  const usable = status.availability === "available";

  const toggle = async (on: boolean) => {
    setError(null);
    if (on) {
      setAsking(true);
      return;
    }
    setAsking(false);
    setPassword("");
    if (!status.enrolled) return;
    setBusy(true);
    try {
      await api.biometricDisable();
      setStatus({ ...status, enrolled: false });
    } catch (err) {
      setError(err instanceof ApiError ? err.code : "unknown");
    } finally {
      setBusy(false);
    }
  };

  const enable = async (e: FormEvent) => {
    e.preventDefault();
    if (!password || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.biometricEnable(password, i18n.language);
      setStatus({ ...status, enrolled: true });
      setAsking(false);
    } catch (err) {
      setError(err instanceof ApiError ? err.code : "unknown");
    } finally {
      setPassword("");
      setBusy(false);
    }
  };

  return (
    <div className="biometric-setting">
      <Switch
        checked={status.enrolled || asking}
        onChange={toggle}
        label={t(`settings.biometric_${method}`)}
        disabled={busy || (!usable && !status.enrolled)}
      />
      <p className="muted small">{t(`settings.biometric_hint_${method}`)}</p>
      {!usable && !status.enrolled && (
        <p className="muted small">
          {status.availability === "notSetUp" ? t(`settings.biometric_not_set_up_${method}`) : t("settings.biometric_unavailable")}
        </p>
      )}
      {asking && !status.enrolled && (
        <form className="biometric-enable" onSubmit={enable}>
          <label className="field">
            <span>{t("settings.biometric_password")}</span>
            <input
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={busy}
              autoFocus
            />
          </label>
          <div className="actions">
            <button type="submit" className="primary" disabled={!password || busy}>
              {busy ? t("settings.biometric_enabling") : t("settings.biometric_enable")}
            </button>
          </div>
        </form>
      )}
      {error && <p className="error-text">{t(errorKey(error), { method: biometricName(method) })}</p>}
    </div>
  );
}
