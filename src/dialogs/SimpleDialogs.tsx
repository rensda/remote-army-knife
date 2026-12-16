import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { getVersion } from "@tauri-apps/api/app";
import QrCode from "../components/QrCode";
import { FEEDBACK_MAIL, SUPPORT_URL } from "../lib/contact";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { Segmented } from "../components/Segmented";
import { Switch } from "../components/Switch";
import { applyAppearance, type Appearance } from "../lib/theme";
import { useTestBuild } from "../lib/testBuild";
import PasswordStrength from "../components/PasswordStrength";
import FolderStylePicker from "../components/FolderStylePicker";
import BiometricSetting from "./BiometricSetting";
import { biometricName } from "../lib/biometric";
import { masterPasswordOk } from "../lib/passwordStrength";
import { errorKey, LANGUAGE_NAMES, LANGUAGES } from "../i18n";
import i18n, { detectLanguage } from "../i18n";
import { keepsChange, useVault } from "../stores/vault";

/** Ask for a folder name (new folder or rename). */
export function FolderDialog({
  title,
  initial,
  initialStyle,
  onSubmit,
  onClose,
}: {
  title: string;
  initial: string;
  /** Given: the dialog also offers icon and colour (the folder's stored keys). */
  initialStyle?: { icon: string | null; color: string | null };
  onSubmit: (name: string, icon: string | null, color: string | null) => Promise<void>;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [name, setName] = useState(initial);
  const [icon, setIcon] = useState(initialStyle?.icon ?? null);
  const [color, setColor] = useState(initialStyle?.color ?? null);
  const [error, setError] = useState<string | null>(null);
  /** Saving can wait for the write lock: a second Enter must not create a second folder. */
  const [saving, setSaving] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim() || saving) return;
    setSaving(true);
    try {
      await onSubmit(name.trim(), icon, color);
      onClose();
    } catch (err) {
      // A change waiting in the core is decided in the save-problem dialog; submitting a
      // new folder again would create it twice.
      if (keepsChange(err)) onClose();
      else setError(err instanceof ApiError ? err.code : "unknown");
    } finally {
      setSaving(false);
    }
  };
  return (
    <Modal title={title} onClose={onClose}>
      <form onSubmit={submit} className="dialog-form">
        <div className="form-group">
          <label className="field">
            <span>{t("folder.name")}</span>
            <input value={name} onChange={(e) => setName(e.target.value)} autoFocus />
          </label>
          {initialStyle && (
            <FolderStylePicker
              icon={icon}
              color={color}
              onChange={(i, c) => {
                setIcon(i);
                setColor(c);
              }}
            />
          )}
          {error && <p className="error-text">{t(errorKey(error))}</p>}
        </div>
        <div className="actions">
          <button type="button" onClick={onClose}>
            {t("common.cancel")}
          </button>
          <button type="submit" className="primary" disabled={!name.trim() || saving}>
            {t("common.ok")}
          </button>
        </div>
      </form>
    </Modal>
  );
}

/** "Symbol und Farbe…": pick a folder's icon and colour. */
export function FolderStyleDialog({
  initial,
  onSubmit,
  onClose,
}: {
  initial: { icon: string | null; color: string | null };
  onSubmit: (icon: string | null, color: string | null) => Promise<void>;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [icon, setIcon] = useState(initial.icon);
  const [color, setColor] = useState(initial.color);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (saving) return;
    setSaving(true);
    try {
      await onSubmit(icon, color);
      onClose();
    } catch (err) {
      if (keepsChange(err)) onClose();
      else setError(err instanceof ApiError ? err.code : "unknown");
    } finally {
      setSaving(false);
    }
  };
  return (
    <Modal title={t("folder.style_title")} onClose={onClose}>
      <form onSubmit={submit} className="dialog-form">
        <div className="form-group">
          <FolderStylePicker
            icon={icon}
            color={color}
            onChange={(i, c) => {
              setIcon(i);
              setColor(c);
            }}
          />
          {error && <p className="error-text">{t(errorKey(error))}</p>}
        </div>
        <div className="actions">
          <button type="button" onClick={onClose}>
            {t("common.cancel")}
          </button>
          <button type="submit" className="primary" disabled={saving}>
            {t("common.ok")}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export function ConfirmDialog({
  text,
  onConfirm,
  onClose,
}: {
  text: string;
  onConfirm: () => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  return (
    <Modal title={t("menu.delete")} onClose={onClose} width={380}>
      <p>{text}</p>
      <div className="actions">
        <button onClick={onClose} autoFocus>
          {t("common.no")}
        </button>
        <button
          className="primary danger"
          onClick={() => {
            onClose();
            onConfirm();
          }}
        >
          {t("common.yes")}
        </button>
      </div>
    </Modal>
  );
}

const AUTOLOCK_CHOICES = [5, 10, 15, 30, 60];

export function SettingsDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation();
  const { settings, saveSettings } = useVault();
  const [language, setLanguage] = useState<string>(settings?.language ?? "");
  const [autolock, setAutolock] = useState<number>(settings?.autolockMinutes ?? 0);
  const [copyOnSelect, setCopyOnSelect] = useState(settings?.copyOnSelect ?? true);
  const [updateOnStart, setUpdateOnStart] = useState(settings?.updateCheckOnStart ?? true);
  const [appearance, setAppearance] = useState<Appearance>(settings?.appearance ?? "system");
  const [kerberosKdc, setKerberosKdc] = useState(settings?.kerberosKdc ?? "");
  if (!settings) return null;

  const save = async () => {
    await saveSettings({
      ...settings,
      language: language || null,
      autolockMinutes: autolock || null,
      copyOnSelect,
      updateCheckOnStart: updateOnStart,
      appearance,
      kerberosKdc: kerberosKdc.trim() || null,
    });
    applyAppearance(appearance);
    await i18n.changeLanguage(detectLanguage(navigator.language, language || null));
    document.documentElement.lang = i18n.language;
    onClose();
  };

  return (
    <Modal title={t("settings.title")} onClose={onClose}>
      <div className="form-group">
        <label className="field">
          <span>{t("settings.language")}</span>
          <select value={language} onChange={(e) => setLanguage(e.target.value)}>
            <option value="">{t("settings.language_system")}</option>
            {LANGUAGES.map((l) => (
              <option key={l} value={l}>
                {LANGUAGE_NAMES[l]}
              </option>
            ))}
          </select>
        </label>
        <div className="field">
          <span>{t("settings.appearance")}</span>
          <Segmented
            value={appearance}
            onChange={setAppearance}
            label={t("settings.appearance")}
            options={[
              { value: "system", label: t("settings.appearance_system") },
              { value: "light", label: t("settings.appearance_light") },
              { value: "dark", label: t("settings.appearance_dark") },
            ]}
          />
        </div>
        <label className="field">
          <span>{t("settings.autolock")}</span>
          <select value={autolock} onChange={(e) => setAutolock(Number(e.target.value))}>
            {AUTOLOCK_CHOICES.map((m) => (
              <option key={m} value={m}>
                {t("settings.minutes", { count: m })}
              </option>
            ))}
            <option value={0}>{t("settings.autolock_never")}</option>
          </select>
        </label>
        <BiometricSetting />
        <Switch checked={copyOnSelect} onChange={setCopyOnSelect} label={t("settings.copy_on_select")} />
        <Switch checked={updateOnStart} onChange={setUpdateOnStart} label={t("settings.update_on_start")} />
        <label className="field">
          <span>{t("settings.kerberos_kdc")}</span>
          <input
            type="text"
            value={kerberosKdc}
            placeholder="dc1.example.local"
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            onChange={(e) => setKerberosKdc(e.target.value)}
          />
        </label>
        <p className="muted small">{t("settings.kerberos_kdc_hint")}</p>
      </div>
      <div className="actions">
        <button onClick={onClose}>{t("common.cancel")}</button>
        <button className="primary" onClick={save}>
          {t("common.save")}
        </button>
      </div>
    </Modal>
  );
}

const APP_NAME = "RAK – Remote Army Knife";

export function AboutDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation();
  const [version, setVersion] = useState("");
  const testBuild = useTestBuild();
  const name = testBuild ? `${APP_NAME} – TEST-BUILD (Updates)` : APP_NAME;
  useEffect(() => {
    getVersion().then(setVersion).catch(() => setVersion("?"));
  }, []);
  return (
    <Modal title={t("about.title")} onClose={onClose} width={440}>
      <p>
        <strong>{name}</strong>
      </p>
      <p>{t("about.version", { version })}</p>
      <p className="muted">{t("about.license")}</p>
      <section className="about-section">
        <h3>{t("about.support_title")}</h3>
        <div className="about-support">
          <div>
            <p>{t("about.support_text")}</p>
            <button onClick={() => api.linkOpen("support").catch(() => {})}>{t("about.support_button")}</button>
          </div>
          <figure>
            <QrCode text={SUPPORT_URL} label={t("about.support_qr", { url: SUPPORT_URL.replace("https://", "") })} />
            <figcaption className="muted">{t("about.support_scan")}</figcaption>
          </figure>
        </div>
      </section>
      <section className="about-section">
        <h3>{t("about.feedback_title")}</h3>
        <p>{t("about.feedback_text")}</p>
        <div className="about-feedback">
          <button onClick={() => api.linkOpen("feature_request").catch(() => {})}>
            {t("about.feedback_button")}
          </button>
          <span className="selectable">{FEEDBACK_MAIL}</span>
        </div>
      </section>
      <div className="actions">
        <button className="primary" onClick={onClose} autoFocus>
          {t("common.close")}
        </button>
      </div>
    </Modal>
  );
}

export function ChangePasswordDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { t } = useTranslation();
  const [old, setOld] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const ok = old.length > 0 && masterPasswordOk(next) && next === repeat && !busy;
  /** Biometric unlock is on for this vault: the change turns it off (spec 21). */
  const [biometric, setBiometric] = useState<string | null>(null);
  useEffect(() => {
    let current = true;
    api
      .biometricStatus(null)
      .then((s) => current && s.method && s.enrolled && setBiometric(biometricName(s.method)))
      .catch(() => {});
    return () => {
      current = false;
    };
  }, []);

  // Not a save that leaves a change waiting: every error (also a busy write lock) stays in
  // this form, and trying again means changing the password again.
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ok) return;
    setBusy(true);
    setError(null);
    try {
      await api.vaultChangePassword(old, next);
      onDone();
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err : new ApiError("unknown"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={t("changepw.title")} onClose={onClose}>
      <form onSubmit={submit} className="dialog-form">
        <div className="form-group">
          <label className="field">
            <span>{t("changepw.old")}</span>
            <input type="password" value={old} onChange={(e) => setOld(e.target.value)} autoFocus />
          </label>
          <label className="field">
            <span>{t("changepw.new")}</span>
            <input type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />
          </label>
          <PasswordStrength password={next} />
          <label className="field">
            <span>{t("changepw.repeat")}</span>
            <input
              type="password"
              autoComplete="new-password"
              value={repeat}
              onChange={(e) => setRepeat(e.target.value)}
            />
          </label>
          {repeat.length > 0 && next !== repeat && <p className="error-text">{t("create.mismatch")}</p>}
          {biometric && <p className="muted small">{t("changepw.biometric_off", { method: biometric })}</p>}
          {error && (
            <p className="error-text">
              {error.code === "vault.busy" && error.who
                ? t("changepw.busy", { who: error.who })
                : t(errorKey(error.code))}
            </p>
          )}
        </div>
        <div className="actions">
          <button type="button" onClick={onClose}>
            {t("common.cancel")}
          </button>
          <button type="submit" className="primary" disabled={!ok}>
            {t("common.ok")}
          </button>
        </div>
      </form>
    </Modal>
  );
}
