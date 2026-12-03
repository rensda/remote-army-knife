import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { dialogText, hostText } from "../lib/dialogText";
import { useSshPrompts, type HostKeyChangedEvent, type HostKeyQuestionEvent } from "../stores/sshPrompts";

interface Props {
  event: HostKeyQuestionEvent | HostKeyChangedEvent;
  onDone: () => void;
  onOpenKnownHosts: () => void;
  /**
   * SSH and SFTP tabs only: the session whose key may be trusted here. With `changedBy` set,
   * the dialog offers "Vertrauen" (the core asks natively). Never for the VNC tunnel.
   */
  trustSessionId?: string | null;
  /** The key was trusted: connect again. */
  onTrusted?: () => void;
}

/** Unknown server key: confirm or cancel. Changed key: warning only, no way to connect. */
export default function HostKeyDialog({ event, onDone, onOpenKnownHosts, trustSessionId, onTrusted }: Props) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (event.type === "hostKeyChanged") {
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
        <p className="error-text">{t("hostkey.text_changed", { host: hostText(event.host), port: event.port })}</p>
        {changedBy && (
          <p className="warn-text">{changedBy === "?" ? t("hostkey.changed_by_unknown") : t("hostkey.changed_by", { by: dialogText(changedBy) })}</p>
        )}
        <dl className="fingerprints">
          <dt>{t("hostkey.old")}</dt>
          <dd className="mono">{dialogText(event.oldFingerprint, 200)}</dd>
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

  const answer = (trust: boolean) => {
    api.promptAnswer(event.promptId, { kind: "hostKey", trust }).catch(() => {});
    useSshPrompts.getState().resolve(event.promptId);
    onDone();
  };

  return (
    <Modal title={t("hostkey.title_unknown")} onClose={() => answer(false)} width={560}>
      <p>{t("hostkey.text_unknown", { host: hostText(event.host), port: event.port })}</p>
      {event.otherAlgorithmsKnown && <p className="warn-text">{t("hostkey.other_known")}</p>}
      <dl className="fingerprints">
        <dt>{t("hostkey.algorithm")}</dt>
        <dd className="mono">{event.algorithm}</dd>
        <dt>{t("hostkey.fingerprint")}</dt>
        <dd className="mono">{dialogText(event.fingerprint, 200)}</dd>
      </dl>
      <div className="actions">
        <button onClick={() => answer(false)} autoFocus>
          {t("common.cancel")}
        </button>
        <button className="primary" onClick={() => answer(true)}>
          {t("hostkey.trust")}
        </button>
      </div>
    </Modal>
  );
}
