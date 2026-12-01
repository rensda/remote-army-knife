import { useTranslation } from "react-i18next";
import { FOLDER_COLOR_KEYS, FOLDER_ICON_KEYS, FolderIcon } from "../lib/folderIcons";

/** Icon grid and colour row for a folder. `null` = default icon / no colour. */
export default function FolderStylePicker({
  icon,
  color,
  onChange,
}: {
  icon: string | null;
  color: string | null;
  onChange: (icon: string | null, color: string | null) => void;
}) {
  const { t } = useTranslation();
  return (
    <div className="folder-style">
      <div role="group" aria-label={t("folder.icon")} className="choices">
        {FOLDER_ICON_KEYS.map((k) => {
          const pressed = k === "folder" ? icon === null || icon === "folder" : icon === k;
          return (
            <button
              key={k}
              type="button"
              className="choice"
              aria-label={t(`folder.icons.${k}`)}
              aria-pressed={pressed}
              title={t(`folder.icons.${k}`)}
              onClick={() => onChange(k === "folder" ? null : k, color)}
            >
              <FolderIcon icon={k} color={color} />
            </button>
          );
        })}
      </div>
      <div role="group" aria-label={t("folder.color")} className="choices">
        <button
          type="button"
          className="choice"
          aria-label={t("folder.no_color")}
          aria-pressed={color === null}
          onClick={() => onChange(icon, null)}
        >
          {t("folder.no_color")}
        </button>
        {FOLDER_COLOR_KEYS.map((k) => (
          <button
            key={k}
            type="button"
            className="choice"
            aria-label={t(`folder.colors.${k}`)}
            aria-pressed={color === k}
            title={t(`folder.colors.${k}`)}
            onClick={() => onChange(icon, k)}
          >
            <span className={`swatch folder-color-${k}`} />
          </button>
        ))}
      </div>
    </div>
  );
}
