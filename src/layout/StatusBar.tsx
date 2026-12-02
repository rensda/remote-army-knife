import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import { errorKey } from "../i18n";
import { useTabs } from "../stores/tabs";
import { useUpdate } from "../stores/update";
import { useVault } from "../stores/vault";
import { serialLabel } from "../types";

const POLL_MS = 30_000;
/** How long a note about the shared vault stays in the status line. */
const VAULT_NOTE_MS = 10_000;

/** `value` for 10 s after it was set; every event sets a new object. */
function useBriefly<T>(value: T | null): T | null {
  const [expired, setExpired] = useState<T | null>(null);
  useEffect(() => {
    if (value === null) return;
    const id = window.setTimeout(() => setExpired(value), VAULT_NOTE_MS);
    return () => window.clearTimeout(id);
  }, [value]);
  return value !== expired ? value : null;
}

/**
 * `onChangePassword`: opens the change-password dialog; without it the weak-password hint is not shown.
 * `onShowUpdate`: opens the update dialog; without it the update hint is not shown.
 * `onShowAudit`: opens the change log; the integrity warning is shown either way.
 */
export default function StatusBar({
  onChangePassword,
  onShowUpdate,
  onShowAudit,
}: {
  onChangePassword?: () => void;
  onShowUpdate?: () => void;
  onShowAudit?: () => void;
}) {
  const { t, i18n } = useTranslation();
  const { status } = useVault();
  const tree = useVault((s) => s.tree);
  const refreshed = useBriefly(useVault((s) => s.lastRefresh));
  const restored = useBriefly(useVault((s) => s.restored));
  const formatRaised = useBriefly(useVault((s) => s.formatRaised));
  // A change waits in the core with its dialog closed: until saved, offer to save it again.
  const problemOpen = useVault((s) => s.saveProblem !== null);
  const answer = useVault((s) => s.answer);
  const weakPassword = useVault((s) => s.weakPassword);
  // The file is older than the mark and "Später entscheiden" was chosen: saving stays blocked.
  const rollback = useVault((s) => s.rollback);
  const dismissWeakPassword = useVault((s) => s.dismissWeakPassword);
  const updateAvailable = useUpdate((s) => s.available);
  const [savingAgain, setSavingAgain] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const rolledBackPending = rollback !== null && status.unsaved === true && !problemOpen;
  const waiting = status.unsaved === true && !problemOpen && rollback === null;
  const saveAgain = async () => {
    if (savingAgain) return;
    setSavingAgain(true);
    setSaveError(null);
    try {
      // still waiting (busy, conflict, upgrade question …): its dialog opens again
      await answer(() => api.vaultSave());
    } catch (e) {
      setSaveError(e instanceof ApiError ? e.code : "unknown");
    } finally {
      setSavingAgain(false);
    }
  };
  // "Meinen Stand zurückschreiben" from the status line; still older → the dialog opens again.
  const writeBack = async () => {
    if (savingAgain) return;
    setSavingAgain(true);
    setSaveError(null);
    try {
      await answer(() => api.vaultWriteBack());
    } catch (e) {
      setSaveError(e instanceof ApiError ? e.code : "unknown");
    } finally {
      setSavingAgain(false);
    }
  };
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

  let left = activeTab ? activeTab.title : "";
  let warn: string | null = null;
  if (activeTab?.protocol === "ssh" || activeTab?.protocol === "sftp") {
    const target = activeTab.info?.target ?? activeTab.title;
    const key = activeTab.protocol === "ssh" ? "status.ssh" : activeTab.info?.mode === "scp" ? "status.scp" : "status.sftp";
    const base = t(key, { target });
    if (activeTab.state === "connected") {
      left = `${base} · ${t("status.host_key_ok")}`;
      if (activeTab.info?.legacy) warn = t("status.legacy");
    } else if (activeTab.state === "connecting") {
      left = `${base} · ${t("status.connecting")}`;
    } else if (activeTab.state === "disconnected") {
      left = `${base} · ${t("status.disconnected")}`;
    }
  }
  if (activeTab?.protocol === "telnet") {
    const base = t("status.telnet", { target: activeTab.info?.target ?? activeTab.title });
    const state =
      activeTab.state === "connected"
        ? ""
        : activeTab.state === "connecting"
          ? ` · ${t("status.connecting")}`
          : ` · ${t("status.disconnected")}`;
    left = `${base}${state}`;
    // spec 7: always visible
    warn = t("status.unencrypted");
  }

  if (activeTab?.protocol === "serial") {
    // The port is known once picked in this tab; otherwise the line settings ("9600 8N1").
    const line = tree.sessions.find((x) => x.id === activeTab.sessionId)?.serial;
    const base = t("status.serial", { target: activeTab.info?.target ?? serialLabel(line) });
    const state =
      activeTab.state === "connecting"
        ? ` · ${t("status.connecting")}`
        : activeTab.state === "disconnected"
          ? ` · ${t("status.disconnected")}`
          : "";
    left = `${base}${state}`;
  }

  // A running recording is always visible (it writes an unencrypted file).
  const recordsText = activeTab?.protocol === "ssh" || activeTab?.protocol === "telnet" || activeTab?.protocol === "serial";
  if (activeTab?.info?.recording && recordsText) {
    left = `${left} · ${t("recording.status", { file: activeTab.info.recording })}`;
  }

  if (activeTab?.protocol === "rdp" || activeTab?.protocol === "hyperv") {
    const parts = [t("status.rdp", { target: activeTab.info?.target ?? activeTab.title })];
    if (activeTab.state === "connected") {
      if (activeTab.info?.cert) parts.push(t(activeTab.info.cert === "ca" ? "status.cert_ca" : "status.cert_pinned"));
      if (activeTab.info?.size) parts.push(activeTab.info.size);
      if (activeTab.info?.scaled) parts.push(t("status.scaled"));
    } else if (activeTab.state === "connecting") {
      parts.push(t("status.connecting"));
    } else if (activeTab.state === "disconnected") {
      parts.push(t("status.disconnected"));
    }
    left = parts.join(" · ");
  }

  if (activeTab?.protocol === "vnc") {
    const parts = [t("status.vnc", { target: activeTab.info?.target ?? activeTab.title })];
    if (activeTab.info?.tunnel) parts.push(t("status.vnc_tunnel", { name: activeTab.info.tunnel }));
    else warn = t("status.unencrypted"); // spec 7: VNC without tunnel is unencrypted
    if (activeTab.state === "connected") {
      if (activeTab.info?.size) parts.push(activeTab.info.size);
      if (activeTab.info?.viewOnly) parts.push(t("status.view_only"));
    } else if (activeTab.state === "connecting") {
      parts.push(t("status.connecting"));
    } else if (activeTab.state === "disconnected") {
      parts.push(t("status.disconnected"));
    }
    left = parts.join(" · ");
  }

  let refreshLine: string | null = null;
  if (refreshed) {
    const time = new Date(refreshed.at).toLocaleTimeString(i18n.language, { hour: "2-digit", minute: "2-digit" });
    refreshLine = refreshed.by
      ? t("status.refreshed", { who: refreshed.by, time })
      : t("status.refreshed_unknown", { time });
  }

  return (
    <footer className="statusbar">
      <span>{left}</span>
      {warn && <span className="warn-text">{warn}</span>}
      {refreshLine && <span role="status">{refreshLine}</span>}
      {restored && <span role="status">{t("status.restored", { names: restored.join(", ") })}</span>}
      {formatRaised && <span role="status">{t("status.format_raised")}</span>}
      {rolledBackPending && (
        <>
          <span className="warn-text">{saveError ? t(errorKey(saveError)) : t("status.rollback_pending")}</span>
          <button className="statusbar-action" onClick={writeBack} disabled={savingAgain}>
            {t("status.rollback_write_back")}
          </button>
        </>
      )}
      {waiting && (
        <>
          <span className="warn-text">{saveError ? t(errorKey(saveError)) : t("status.pending")}</span>
          <button className="statusbar-action" onClick={saveAgain} disabled={savingAgain}>
            {t("status.save_again")}
          </button>
        </>
      )}
      {status.auditWarning && (
        <>
          <span className="warn-text">{t("status.audit_warning")}</span>
          {onShowAudit && (
            <button className="statusbar-action" onClick={onShowAudit}>
              {t("status.audit_show")}
            </button>
          )}
        </>
      )}
      {weakPassword && onChangePassword && (
        <>
          <span className="warn-text">{t("status.weak_password")}</span>
          <button className="statusbar-action" onClick={onChangePassword}>
            {t("status.weak_change")}
          </button>
          <button className="statusbar-action" onClick={dismissWeakPassword}>
            {t("status.weak_dismiss")}
          </button>
        </>
      )}
      {updateAvailable && onShowUpdate && (
        <>
          <span>{t("update.hint", { version: updateAvailable.version ?? "" })}</span>
          <button className="statusbar-action" onClick={onShowUpdate}>
            {t("update.hint_show")}
          </button>
        </>
      )}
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
