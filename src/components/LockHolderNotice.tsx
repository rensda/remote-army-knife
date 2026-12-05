import { useTranslation } from "react-i18next";
import type { LockHolder } from "../types";
import { formatDate } from "../tabs/files/format";

/** Non-blocking hint about the vault's lock file: open elsewhere, or only last opened there. */
export default function LockHolderNotice({
  holder,
  onDismiss,
}: {
  holder: LockHolder;
  onDismiss: () => void;
}) {
  const { t, i18n } = useTranslation();
  // No time either when there is one but no date can hold it.
  const time = (holder.at == null ? "" : formatDate(Math.floor(holder.at / 1000), i18n.language)) || null;
  const stale = holder.state === "stale" && time !== null;
  let text: string;
  if (stale) text = t("unlock.last_opened", { host: holder.host, time });
  else if (holder.state === "legacy" && time !== null)
    text = t("unlock.in_use_since", { host: holder.host, pid: holder.pid, time });
  else text = t("unlock.in_use_by", { host: holder.host, pid: holder.pid });
  return (
    <div className={stale ? "notice" : "notice warn"} role="status">
      <span>{text}</span>
      <button onClick={onDismiss} aria-label={t("common.close")}>
        ✕
      </button>
    </div>
  );
}
