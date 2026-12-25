import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import { errorKey } from "../i18n";
import { nameText } from "../lib/dialogText";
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
  // A ping tab shows its title only: no protocol, no security claim and no connection state
  // of the session it pings (spec 20).
  const conn = activeTab?.kind === "ping" ? undefined : activeTab;
  let warn: string | null = null;
  if (conn?.protocol === "ssh" || conn?.protocol === "sftp") {
    const target = conn.info?.target ?? conn.title;
    const key = conn.protocol === "ssh" ? "status.ssh" : conn.info?.mode === "scp" ? "status.scp" : "status.sftp";
    const base = t(key, { target });
    if (conn.state === "connected") {
      left = `${base} · ${t("status.host_key_ok")}`;
      if (conn.info?.legacy) warn = t("status.legacy");
    } else if (conn.state === "connecting") {
      left = `${base} · ${t("status.connecting")}`;
    } else if (conn.state === "disconnected") {
      left = `${base} · ${t("status.disconnected")}`;
    }
  }
  if (conn?.protocol === "telnet") {
    const base = t("status.telnet", { target: conn.info?.target ?? conn.title });
    const state =
      conn.state === "connected" ? "" : conn.state === "connecting" ? ` · ${t("status.connecting")}` : ` · ${t("status.disconnected")}`;
    left = `${base}${state}`;
    // spec 7: always visible
    warn = t("status.unencrypted");
  }

  if (conn?.protocol === "serial") {
    // The port is known once picked in this tab; otherwise the line settings ("9600 8N1").
    const line = tree.sessions.find((x) => x.id === conn.sessionId)?.serial;
    const base = t("status.serial", { target: conn.info?.target ?? serialLabel(line) });
    const state =
      conn.state === "connecting"
        ? ` · ${t("status.connecting")}`
        : conn.state === "disconnected"
          ? ` · ${t("status.disconnected")}`
          : "";
    left = `${base}${state}`;
  }

  // A running recording is always visible (it writes an unencrypted file).
  const recordsText = conn?.protocol === "ssh" || conn?.protocol === "telnet" || conn?.protocol === "serial";
  if (conn?.info?.recording && recordsText) {
    left = `${left} · ${t("recording.status", { file: conn.info.recording })}`;
  }

  if (conn?.protocol === "rdp" || conn?.protocol === "hyperv") {
    const parts = [t("status.rdp", { target: conn.info?.target ?? conn.title })];
    if (conn.info?.vm) parts.push(t("targetConfirm.vm", { name: conn.info.vm }));
    if (conn.state === "connected") {
      if (conn.info?.cert) parts.push(t(conn.info.cert === "ca" ? "status.cert_ca" : "status.cert_pinned"));
      if (conn.info?.size) parts.push(conn.info.size);
      if (conn.info?.scaled) parts.push(t("status.scaled"));
    } else if (conn.state === "connecting") {
      parts.push(t("status.connecting"));
    } else if (conn.state === "disconnected") {
      parts.push(t("status.disconnected"));
    }
    left = parts.join(" · ");
  }

  if (conn?.protocol === "vnc") {
    const parts = [t("status.vnc", { target: conn.info?.target ?? conn.title })];
    const { tunnel, tunnelTarget } = conn.info ?? {};
    // The name is the session's; where it logs in tells the core, as in the target question.
    if (tunnel) parts.push(t("status.vnc_tunnel", { name: nameText(tunnel) + (tunnelTarget ? ` = ${tunnelTarget}` : "") }));
    else warn = t("status.unencrypted"); // spec 7: VNC without tunnel is unencrypted
    if (conn.state === "connected") {
      if (conn.info?.size) parts.push(conn.info.size);
      if (conn.info?.viewOnly) parts.push(t("status.view_only"));
    } else if (conn.state === "connecting") {
      parts.push(t("status.connecting"));
    } else if (conn.state === "disconnected") {
      parts.push(t("status.disconnected"));
    }
    left = parts.join(" · ");
  }

  let refreshLine: string | null = null;
  if (refreshed) {
    const time = new Date(refreshed.at).toLocaleTimeString(i18n.language, { hour: "2-digit", minute: "2-digit" });
    refreshLine = refreshed.by ? t("status.refreshed", { who: refreshed.by, time }) : t("status.refreshed_unknown", { time });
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
        {remaining === null ? t("status.autolock_off") : t("status.lock_in", { minutes: Math.max(1, Math.ceil(remaining / 60)) })}
      </span>
    </footer>
  );
}
