import { useTranslation } from "react-i18next";
import Modal from "../components/Modal";

/**
 * Spec 7: before the first unencrypted connection, say so plainly — Telnet (nothing is
 * encrypted) or VNC without SSH tunnel (weak authentication, usually unencrypted).
 */
export default function InsecureWarningDialog({
  protocol = "telnet",
  target,
  onConnect,
  onCancel,
}: {
  protocol?: "telnet" | "vnc";
  target: string;
  onConnect: () => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  return (
    <Modal title={t(`${protocol}.warning_title`)} onClose={onCancel} width={500}>
      <p className="warn-text">{t(`${protocol}.warning_text`, { target })}</p>
      <p>{t(`${protocol}.warning_hint`)}</p>
      <div className="actions">
        <button onClick={onCancel} autoFocus>
          {t("common.cancel")}
        </button>
        <button className="primary danger" onClick={onConnect}>
          {t("telnet.connect_anyway")}
        </button>
      </div>
    </Modal>
  );
}
