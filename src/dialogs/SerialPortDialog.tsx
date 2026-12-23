import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import type { PortInfo } from "../types";

interface Props {
  sessionId: string;
  /** The port was saved for this PC: connect now. */
  onChosen: (port: string) => void;
  onCancel: () => void;
}

/** Picks the serial port of this PC for a session (kept in this PC's settings, not in the vault). */
export default function SerialPortDialog({ sessionId, onChosen, onCancel }: Props) {
  const { t } = useTranslation();
  const [ports, setPorts] = useState<PortInfo[] | null>(null);
  const [picked, setPicked] = useState("");
  const [typed, setTyped] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(() => {
    api
      .serialListPorts()
      .then((l) => setPorts(l ?? []))
      .catch(() => setPorts([]));
  }, []);
  useEffect(refresh, [refresh]);

  const port = typed.trim() || picked;

  const use = async () => {
    if (!port || busy) return;
    setBusy(true);
    setError(null);
    try {
      if (await api.serialSetPort(sessionId, port)) onChosen(port);
      else setBusy(false);
    } catch (e) {
      setError(e instanceof ApiError ? e.code : "unknown");
      setBusy(false);
    }
  };

  return (
    <Modal title={t("serial.port_title")} onClose={onCancel} width={480}>
      <p>{t("serial.port_text")}</p>
      {ports === null ? (
        <p className="muted">…</p>
      ) : ports.length === 0 ? (
        <p className="muted">{t("serial.port_none")}</p>
      ) : (
        <div role="radiogroup" aria-label={t("serial.port_title")} className="port-list">
          {ports.map((p) => (
            <label key={p.name} className="check">
              <input
                type="radio"
                name="serial-port"
                value={p.name}
                checked={picked === p.name && !typed.trim()}
                onChange={() => {
                  setPicked(p.name);
                  setTyped("");
                }}
              />
              <span className="mono">{p.name}</span>
              {p.label && <span className="muted small"> {p.label}</span>}
            </label>
          ))}
        </div>
      )}
      <label className="field">
        <span>{t("serial.port_other")}</span>
        <input
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          placeholder={t("serial.port_other_placeholder")}
          autoComplete="off"
          spellCheck={false}
        />
      </label>
      {error && (
        <p className="error-text" role="alert">
          {t(errorKey(error))}
        </p>
      )}
      <div className="actions">
        <button onClick={refresh}>{t("serial.refresh")}</button>
        <button onClick={onCancel}>{t("common.cancel")}</button>
        <button className="primary" onClick={use} disabled={!port || busy}>
          {t("serial.use_port")}
        </button>
      </div>
    </Modal>
  );
}
