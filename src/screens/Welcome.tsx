import { useTranslation } from "react-i18next";
import { pickExistingVault } from "../lib/vaultFiles";

interface Props {
  onCreateNew: () => void;
  onSelectVault: (path: string) => void;
}

export default function Welcome({ onCreateNew, onSelectVault }: Props) {
  const { t } = useTranslation();
  const openExisting = async () => {
    const p = await pickExistingVault();
    if (p) onSelectVault(p);
  };
  return (
    <div className="screen-card">
      <h1>{t("welcome.title")}</h1>
      <p className="muted">{t("welcome.subtitle")}</p>
      <div className="actions column">
        <button className="primary" onClick={onCreateNew} autoFocus>
          {t("welcome.create")}
        </button>
        <button onClick={openExisting}>{t("welcome.open")}</button>
      </div>
    </div>
  );
}
