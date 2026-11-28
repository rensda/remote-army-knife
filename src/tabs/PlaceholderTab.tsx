import { useTranslation } from "react-i18next";
import type { Tab } from "../stores/tabs";
import { PROTOCOL_BADGE } from "../types";

export default function PlaceholderTab({ tab }: { tab: Tab }) {
  const { t } = useTranslation();
  return (
    <div className="placeholder-tab">
      <span className={`badge ${tab.protocol}`}>{PROTOCOL_BADGE[tab.protocol]}</span>
      <p>{t("tabs.not_implemented", { protocol: PROTOCOL_BADGE[tab.protocol] })}</p>
    </div>
  );
}
