import { useTranslation } from "react-i18next";
import Modal from "../components/Modal";

/** Spec 7: before the first Telnet connection, say plainly that nothing is encrypted. */
export default function InsecureWarningDialog({
  target,
  onConnect,
  onCancel,
}: {
  target: string;
  onConnect: () => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  return (
    <Modal title={t("telnet.warning_title")} onClose={onCancel} width={500}>
      <p className="warn-text">{t("telnet.warning_text", { target })}</p>
      <p>{t("telnet.warning_hint")}</p>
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
