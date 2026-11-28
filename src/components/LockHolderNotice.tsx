import { useTranslation } from "react-i18next";
import type { LockHolder } from "../types";

/** Non-blocking hint that the vault is also open somewhere else. */
export default function LockHolderNotice({
  holder,
  onDismiss,
}: {
  holder: LockHolder;
  onDismiss: () => void;
}) {
  const { t } = useTranslation();
  return (
    <div className="notice warn" role="status">
      <span>{t("unlock.in_use_by", { host: holder.host, pid: holder.pid })}</span>
      <button onClick={onDismiss} aria-label={t("common.close")}>
        ✕
      </button>
    </div>
  );
}
