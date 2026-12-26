import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { dialogText, fingerprintText, urlHostText } from "../lib/dialogText";
import type { HostKeyChangedEvent } from "../stores/sshPrompts";

interface Props {
  event: HostKeyChangedEvent;
  onDone: () => void;
  onOpenKnownHosts: () => void;
  /**
   * The SSH or SFTP session whose key may be trusted here (for VNC the one it tunnels
   * through). With `changedBy` set, the dialog offers "Vertrauen" (the core asks natively).
   */
  trustSessionId?: string | null;
  /** The key was trusted: connect again. */
  onTrusted?: () => void;
}

/**
 * Changed server key: a warning, no way to connect (except "Vertrauen" for a key a colleague put
 * in the vault, which the core confirms natively). A new key is asked by the core itself.
 */
export default function HostKeyDialog({ event, onDone, onOpenKnownHosts, trustSessionId, onTrusted }: Props) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const changedBy = event.changedBy ?? null;

  const trust = async () => {
    if (!trustSessionId || busy) return;
    setBusy(true);
    setError(null);
    try {
      if (await api.sessionTrustKey(trustSessionId, event.newFingerprint)) {
        onDone();
        onTrusted?.();
      }
    } catch (e) {
      setError(e instanceof ApiError ? e.code : "unknown");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={t("hostkey.title_changed")} onClose={onDone} width={560}>
      <p className="error-text">{t("hostkey.text_changed", { host: urlHostText(event.host), port: event.port })}</p>
      {changedBy && (
        <p className="warn-text">
          {changedBy === "?" ? t("hostkey.changed_by_unknown") : t("hostkey.changed_by", { by: dialogText(changedBy) })}
        </p>
      )}
      <dl className="fingerprints">
        <dt>{t("hostkey.old")}</dt>
        <dd className="mono">{fingerprintText("ssh", event.oldFingerprint, t("knownhosts.invalid_fingerprint"))}</dd>
        <dt>{t("hostkey.new")}</dt>
        <dd className="mono">{dialogText(event.newFingerprint, 200)}</dd>
      </dl>
      {error && <p className="error-text">{t(errorKey(error))}</p>}
      <div className="actions">
        {changedBy && trustSessionId && (
          <button onClick={() => void trust()} disabled={busy}>
            {t("hostkey.trust_changed")}
          </button>
        )}
        <button
          onClick={() => {
            onDone();
            onOpenKnownHosts();
          }}
        >
          {t("hostkey.open_known_hosts")}
        </button>
        <button className="primary" onClick={onDone} autoFocus>
          {t("common.close")}
        </button>
      </div>
    </Modal>
  );
}
