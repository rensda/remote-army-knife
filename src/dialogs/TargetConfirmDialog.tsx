import { useEffect, useRef, useState } from "react";
import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { addressText, nameText, vmText } from "../lib/dialogText";
import { PROTOCOL_BADGE, type TargetChange, type TargetDto } from "../types";

/**
 * `localhost:5900 (VNC, Eintrag „Domain-Admin“, über Tunnel „Jump“ = admin@10.0.0.5:22)`: the core
 * sends data, not words. A host is shown in full (its end tells where the password goes), other names capped.
 */
export function describeTarget(t: TFunction, d: TargetDto, asKept = false): string {
  const where = addressText(d, asKept);
  const parts: string[] = [];
  if (d.protocol) parts.push(PROTOCOL_BADGE[d.protocol] === "SCP" ? "SFTP" : PROTOCOL_BADGE[d.protocol]);
  if (d.secretKind === "own") parts.push(t("targetConfirm.secret_own"));
  else if (d.secretKind === "credential")
    parts.push(
      d.secretName
        ? t("targetConfirm.secret_credential", { name: nameText(d.secretName) })
        : t("targetConfirm.secret_credential_unnamed"),
    );
  if (d.tunnelName) {
    const at = d.tunnelTarget ? ` = ${addressText(d.tunnelTarget, asKept)}` : "";
    parts.push(t("targetConfirm.tunnel", { name: nameText(d.tunnelName) }) + at);
  }
  if (d.vm) parts.push(t("targetConfirm.vm", { name: vmText(d.vm) }));
  return parts.length ? `${where} (${parts.join(", ")})` : where;
}

interface Props {
  sessionId: string;
  change: TargetChange;
  /** This PC confirmed the target (the core's own question was answered with yes). */
  onConfirmed: () => void;
  /** "Ohne gespeicherte Zugangsdaten verbinden". */
  onWithout: () => void;
  onCancel: () => void;
}

/**
 * M5: a stored secret would go to a target this PC has not confirmed (a new session from a
 * colleague, or one whose target changed). "Senden und merken" asks the core, which asks
 * natively once more before it remembers anything.
 */
export default function TargetConfirmDialog({ sessionId, change: first, onConfirmed, onWithout, onCancel }: Props) {
  const { t } = useTranslation();
  const [change, setChange] = useState(first);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  /** Cancelled, or closed with its tab, while the core still asks or saves: nothing connects then. */
  const gone = useRef(false);
  useEffect(() => {
    gone.current = false;
    return () => {
      gone.current = true;
    };
  }, []);

  const send = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      if ((await api.sessionConfirmTarget(sessionId, change.token)) && !gone.current) onConfirmed();
    } catch (e) {
      // Changed again meanwhile: show the new target, never confirm it unseen.
      if (e instanceof ApiError && e.targetChange) setChange(e.targetChange);
      else setError(e instanceof ApiError ? e.code : "unknown");
    } finally {
      setBusy(false);
    }
  };

  const text = t("targetConfirm.text", {
    by: nameText(change.by),
    old: change.old ? describeTarget(t, change.old, true) : t("targetConfirm.never_connected"),
    new: describeTarget(t, change.new),
  });

  return (
    <Modal title={t("targetConfirm.title")} onClose={onCancel} width={560}>
      <p className="warn-text">{text}</p>
      {error && <p className="error-text">{t(errorKey(error))}</p>}
      <div className="actions">
        <button onClick={onCancel} autoFocus>
          {t("common.cancel")}
        </button>
        <button onClick={onWithout} disabled={busy}>
          {t("targetConfirm.without")}
        </button>
        <button className="primary" onClick={() => void send()} disabled={busy}>
          {t("targetConfirm.send")}
        </button>
      </div>
    </Modal>
  );
}
