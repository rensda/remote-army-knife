// Replaced by the full layout A in Task 10.
import { useTranslation } from "react-i18next";
import { useVault } from "../stores/vault";

interface Props {
  onNewVault: () => void;
  onOpenVault: (path: string) => void;
}

export default function MainWindow(_props: Props) {
  const { t } = useTranslation();
  const { status, lock } = useVault();
  return (
    <div className="screen">
      <div className="screen-card">
        <h1>{status.name}</h1>
        <button onClick={() => lock()}>{t("menu.lock")}</button>
      </div>
    </div>
  );
}
