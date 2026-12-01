import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { ApiError } from "../api";
import { FolderIcon, FOLDER_ICONS } from "../components/FolderIcon";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { keepsChange } from "../stores/vault";

/** Ask for a vault folder's name and icon (new folder or rename). */
export default function VaultFolderDialog({
  title,
  initialName,
  initialIcon,
  onSubmit,
  onClose,
}: {
  title: string;
  initialName: string;
  initialIcon: string | null;
  onSubmit: (name: string, icon: string | null) => Promise<void>;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [name, setName] = useState(initialName);
  // An icon from a newer version stays as it is until another one is picked.
  const [icon, setIcon] = useState(initialIcon ?? "folder");
  const [error, setError] = useState<string | null>(null);
  /** Saving can wait for the write lock: a second Enter must not create a second folder. */
  const [saving, setSaving] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim() || saving) return;
    setSaving(true);
    try {
      await onSubmit(name.trim(), icon === "folder" ? null : icon);
      onClose();
    } catch (err) {
      // A change waiting in the core is decided in the save-problem dialog.
      if (keepsChange(err)) onClose();
      else setError(err instanceof ApiError ? err.code : "unknown");
    } finally {
      setSaving(false);
    }
  };
  return (
    <Modal title={title} onClose={onClose}>
      <form onSubmit={submit} className="dialog-form">
        <label className="field">
          <span>{t("folder.name")}</span>
          <input value={name} onChange={(e) => setName(e.target.value)} autoFocus />
        </label>
        <div className="field">
          <span>{t("folderIcon.label")}</span>
          <div className="icon-picker" role="group" aria-label={t("folderIcon.label")}>
            {FOLDER_ICONS.map((key) => (
              <button
                key={key}
                type="button"
                className="icon-picker-item"
                aria-label={t(`folderIcon.${key}`)}
                title={t(`folderIcon.${key}`)}
                aria-pressed={icon === key}
                onClick={() => setIcon(key)}
              >
                <FolderIcon icon={key} />
              </button>
            ))}
          </div>
        </div>
        {error && <p className="error-text">{t(errorKey(error))}</p>}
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
