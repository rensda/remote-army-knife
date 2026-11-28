import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import { useTabs } from "../stores/tabs";
import { useVault } from "../stores/vault";

const POLL_MS = 30_000;

export default function StatusBar() {
  const { t } = useTranslation();
  const { status } = useVault();
  const activeTab = useTabs((s) => s.tabs.find((x) => x.id === s.activeId));
  const [remaining, setRemaining] = useState<number | null>(null);

  useEffect(() => {
    let alive = true;
    const poll = () =>
      api
        .autolockRemaining()
        .then((r) => alive && setRemaining(r))
        .catch(() => {});
    poll();
    const id = window.setInterval(poll, POLL_MS);
    // Activity resets the timer in the core; refresh shortly after input.
    const onInput = () => window.setTimeout(poll, 500);
    window.addEventListener("keydown", onInput);
    window.addEventListener("mousedown", onInput);
    return () => {
      alive = false;
      window.clearInterval(id);
      window.removeEventListener("keydown", onInput);
      window.removeEventListener("mousedown", onInput);
    };
  }, []);

  return (
    <footer className="statusbar">
      <span>{activeTab ? activeTab.title : ""}</span>
      <span className="spacer" />
      <span>{t("status.vault", { name: status.name ?? "" })}</span>
      <span>
        {remaining === null
          ? t("status.autolock_off")
          : t("status.lock_in", { minutes: Math.max(1, Math.ceil(remaining / 60)) })}
      </span>
    </footer>
  );
}
