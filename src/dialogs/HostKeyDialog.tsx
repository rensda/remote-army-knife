import { useTranslation } from "react-i18next";
import { api } from "../api";
import Modal from "../components/Modal";
import { useSshPrompts, type HostKeyChangedEvent, type HostKeyQuestionEvent } from "../stores/sshPrompts";

interface Props {
  event: HostKeyQuestionEvent | HostKeyChangedEvent;
  onDone: () => void;
  onOpenKnownHosts: () => void;
}

/** Unknown server key: confirm or cancel. Changed key: warning only, no way to connect. */
export default function HostKeyDialog({ event, onDone, onOpenKnownHosts }: Props) {
  const { t } = useTranslation();

  if (event.type === "hostKeyChanged") {
    return (
      <Modal title={t("hostkey.title_changed")} onClose={onDone} width={560}>
        <p className="error-text">{t("hostkey.text_changed", { host: event.host, port: event.port })}</p>
        <dl className="fingerprints">
          <dt>{t("hostkey.old")}</dt>
          <dd className="mono">{event.oldFingerprint}</dd>
          <dt>{t("hostkey.new")}</dt>
          <dd className="mono">{event.newFingerprint}</dd>
        </dl>
        <div className="actions">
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
      <p>{t("hostkey.text_unknown", { host: event.host, port: event.port })}</p>
      {event.otherAlgorithmsKnown && <p className="warn-text">{t("hostkey.other_known")}</p>}
      <dl className="fingerprints">
        <dt>{t("hostkey.algorithm")}</dt>
        <dd className="mono">{event.algorithm}</dd>
        <dt>{t("hostkey.fingerprint")}</dt>
        <dd className="mono">{event.fingerprint}</dd>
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
