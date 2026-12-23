import { useEffect, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError, type RolledBackInfo } from "../api";
import { RolledBackOpenDialog } from "../dialogs/RolledBackDialog";
import { errorKey } from "../i18n";
import { useVault } from "../stores/vault";
import { useUpdate } from "../stores/update";
import UpdateDialog from "../dialogs/UpdateDialog";
import { masterPasswordOk } from "../lib/passwordStrength";
import { pickExistingVault, vaultName } from "../lib/vaultFiles";
import { biometricName } from "../lib/biometric";
import type { BiometricMethod, OpenResult, SettingsReset, UpdateCheck } from "../types";

const RESET_TEXT = {
  damaged: "unlock.settings_reset_damaged",
  entries: "unlock.settings_reset_entries",
  unreadable: "unlock.settings_reset_unreadable",
} as const;

interface Props {
  vaultPath: string;
  recent: string[];
  /** Copy with changes the last lock could not save. */
  recovery?: string | null;
  /** settings.json could not be read; unlocking waits until the user acknowledged it. */
  settingsReset?: SettingsReset | null;
  onUnlocked: (result: OpenResult) => void;
  onSelectVault: (path: string) => void;
  onCreateNew: () => void;
}

export default function Unlock({ vaultPath, recent, recovery, settingsReset, onUnlocked, onSelectVault, onCreateNew }: Props) {
  const { t, i18n } = useTranslation();
  const [password, setPassword] = useState("");
  /** Windows Hello / Touch ID is on for this vault on this computer (spec 21). */
  const [biometric, setBiometric] = useState<BiometricMethod | null>(null);
  /** The method the last error names (kept after the button went away). */
  const [errorMethod, setErrorMethod] = useState<BiometricMethod | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  /** The file is older than the newest state this PC saw; the question is open (the typed
   *  password waits here for it, or for the retry after the mark was forgotten). */
  const [rolled, setRolled] = useState<RolledBackInfo | null>(null);
  const [rolledError, setRolledError] = useState<string | null>(null);
  /** The update dialog: `initial` is the start check's result; without it the dialog checks. */
  const [updateDialog, setUpdateDialog] = useState<{ initial?: UpdateCheck } | null>(null);
  const available = useUpdate((u) => u.available);
  const field = useRef<HTMLInputElement>(null);

  useEffect(() => {
    let current = true;
    setBiometric(null);
    api
      .biometricStatus(vaultPath)
      .then((s) => {
        if (current && s.method && s.enrolled && s.availability === "available") setBiometric(s.method);
      })
      .catch(() => {});
    return () => {
      current = false;
    };
  }, [vaultPath]);

  const opened = (result: OpenResult, typed: string | null) => {
    // Judged here and only the verdict leaves this component. Unlocked without typing it:
    // nothing to judge.
    useVault.setState({ weakPassword: typed !== null && !masterPasswordOk(typed) });
    setPassword("");
    setRolled(null);
    onUnlocked(result);
  };

  const attempt = async () => {
    setBusy(true);
    setError(null);
    try {
      opened(await api.vaultOpen(vaultPath, password), password);
    } catch (err) {
      const info = err instanceof ApiError ? err.rolledBack : null;
      if (info) {
        setRolledError(null);
        setRolled(info);
        return;
      }
      setError(err instanceof ApiError ? err.code : "unknown");
      // The core knows of reset settings this screen did not show yet.
      if (err instanceof ApiError && err.code === "vault.settings_reset_unconfirmed") {
        await useVault
          .getState()
          .refresh()
          .catch(() => {});
      }
      setPassword("");
      field.current?.focus();
    } finally {
      setBusy(false);
    }
  };

  /** Same open path in the core as the password; the password field stays for the fallback. */
  const unlockBiometric = async () => {
    if (!biometric || busy) return;
    const method = biometric;
    setBusy(true);
    setError(null);
    try {
      opened(await api.biometricUnlock(vaultPath, i18n.language), null);
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "unknown";
      // Turned off by the core (password changed, key broken): the button goes.
      if (code === "biometric.stale" || code === "biometric.invalid" || code === "biometric.not_enrolled") {
        setBiometric(null);
      }
      // A rollback needs the password for the decision (accept or forget).
      setError(code === "vault.rolled_back" ? "unlock.biometric_rolled_back" : code);
      setErrorMethod(method);
      field.current?.focus();
    } finally {
      setBusy(false);
    }
  };

  const errorText = (code: string) => (code.startsWith("unlock.") ? t(code) : t(errorKey(code), { method: biometricName(errorMethod) }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!password || busy || settingsReset) return;
    await attempt();
  };

  const closeRolled = () => {
    setRolled(null);
    setRolledError(null);
    setPassword("");
    field.current?.focus();
  };

  /** Same key: the core asks once more in a native dialog; `null` = declined, stay here. */
  const accept = async () => {
    if (!rolled) return;
    setRolledError(null);
    try {
      const result = await api.vaultOpenAcceptOlder(vaultPath, password, rolled.file);
      if (result) opened(result, password);
    } catch (err) {
      const info = err instanceof ApiError ? err.rolledBack : null;
      if (info)
        setRolled(info); // another file is there now: ask about that one
      else setRolledError(err instanceof ApiError ? err.code : "unknown");
    }
  };

  /** Other key: only after the core's own warning; then the open is a first contact. */
  const forget = async () => {
    setRolledError(null);
    try {
      if (!(await api.vaultForgetMark(vaultPath))) return;
    } catch (err) {
      setRolledError(err instanceof ApiError ? err.code : "unknown");
      return;
    }
    setRolled(null);
    setBiometric(null); // the core turned it off together with the stored state
    await attempt();
  };

  const openOther = async () => {
    const p = await pickExistingVault();
    if (p) onSelectVault(p);
  };

  const others = recent.filter((p) => p !== vaultPath);

  const acknowledgeReset = async () => {
    await api.settingsResetAcknowledge().catch(() => {});
    useVault.setState((v) => ({ status: { ...v.status, settingsReset: null } }));
    setError(null);
    field.current?.focus();
  };

  const dismissRecovery = async () => {
    await api.vaultRecoveryDismiss().catch(() => {});
    useVault.setState((v) => ({ status: { ...v.status, recovery: null } }));
  };

  return (
    <>
      <form className="screen-card" onSubmit={submit}>
        <h1>{t("unlock.title")}</h1>
        <div className="vault-name">
          <strong>{vaultName(vaultPath)}</strong>
          <div className="muted path">{vaultPath}</div>
        </div>
        {settingsReset && (
          <div className="warn-text" role="alert">
            <p>{t(RESET_TEXT[settingsReset.kind])}</p>
            <p>{t("unlock.settings_reset_effect")}</p>
            {settingsReset.copy && <p>{t("unlock.settings_reset_copy", { path: settingsReset.copy })}</p>}
            <button type="button" onClick={acknowledgeReset}>
              {t("unlock.settings_reset_ack")}
            </button>
          </div>
        )}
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
        {error && <p className="error-text">{errorText(error)}</p>}
        {error === "vault.unsupported_version" && (
          <div className="actions">
            <button type="button" onClick={() => setUpdateDialog({})}>
              {t("unlock.update_now")}
            </button>
          </div>
        )}

        <div className="actions">
          {biometric && (
            <button type="button" onClick={unlockBiometric} disabled={busy || !!settingsReset}>
              {t(`unlock.biometric_${biometric}`)}
            </button>
          )}
          <button type="submit" className="primary" disabled={!password || busy || !!settingsReset}>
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

        {available && (
          <p className="muted">
            {t("update.hint", { version: available.version ?? "" })}{" "}
            <button type="button" className="link" onClick={() => setUpdateDialog({ initial: available })}>
              {t("update.hint_show")}
            </button>
          </p>
        )}

        <div className="actions secondary">
          <button type="button" onClick={openOther}>
            {t("unlock.other")}
          </button>
          <button type="button" onClick={onCreateNew}>
            {t("unlock.new")}
          </button>
          <button type="button" onClick={() => setUpdateDialog({})}>
            {t("menu.check_updates")}
          </button>
        </div>
      </form>
      {updateDialog && <UpdateDialog initial={updateDialog.initial} onClose={() => setUpdateDialog(null)} />}
      {rolled && (
        <RolledBackOpenDialog
          info={rolled}
          onAccept={accept}
          onCancel={closeRolled}
          onForget={rolled.otherKey ? forget : undefined}
          error={rolledError}
        />
      )}
    </>
  );
}
