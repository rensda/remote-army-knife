import { useTranslation } from "react-i18next";
import { api } from "../api";
import Modal from "../components/Modal";
import { dialogText, hostText } from "../lib/dialogText";
import { useSshPrompts, type RdpCertQuestionEvent } from "../stores/sshPrompts";

/**
 * RDP certificate not vouched for by a system CA (spec 7): confirm a new one, or confirm a
 * changed one after a warning with both fingerprints. No hard block: Windows renews these
 * certificates by itself.
 */
export default function RdpCertDialog({ event }: { event: RdpCertQuestionEvent }) {
  const { t } = useTranslation();
  const changed = event.oldFingerprint != null;

  const answer = (trust: boolean) => {
    api.promptAnswer(event.promptId, { kind: "hostKey", trust }).catch(() => {});
    useSshPrompts.getState().resolve(event.promptId);
  };

  return (
    <Modal
      title={changed ? t("rdp.cert.title_changed") : t("rdp.cert.title_unknown")}
      onClose={() => answer(false)}
      width={600}
    >
      <p className={changed ? "warn-text" : undefined}>
        {t(changed ? "rdp.cert.text_changed" : "rdp.cert.text_unknown", { host: hostText(event.host), port: event.port })}
      </p>
      {event.changedBy && (
        <p className="warn-text">{event.changedBy === "?" ? t("hostkey.changed_by_unknown") : t("hostkey.changed_by", { by: dialogText(event.changedBy) })}</p>
      )}
      {event.nameMismatch && <p className="warn-text">{t("rdp.cert.name_mismatch", { host: hostText(event.host) })}</p>}
      <dl className="fingerprints">
        {changed && (
          <>
            <dt>{t("rdp.cert.old")}</dt>
            <dd className="mono">{dialogText(event.oldFingerprint ?? "", 200)}</dd>
          </>
        )}
        <dt>{changed ? t("rdp.cert.new") : t("rdp.cert.fingerprint")}</dt>
        <dd className="mono">{dialogText(event.fingerprint, 200)}</dd>
      </dl>
      {changed && <p className="muted">{t("rdp.cert.renewal_hint")}</p>}
      <div className="actions">
        <button onClick={() => answer(false)} autoFocus={changed}>
          {t("common.cancel")}
        </button>
        <button className={changed ? "danger primary" : "primary"} onClick={() => answer(true)} autoFocus={!changed}>
          {changed ? t("rdp.cert.trust_new") : t("rdp.cert.trust")}
        </button>
      </div>
    </Modal>
  );
}
