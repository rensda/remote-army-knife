import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import Modal from "../components/Modal";
import { useSshPrompts, type TransferConflictEvent } from "../stores/sshPrompts";
import type { ConflictChoice } from "../types";

/** The target of an upload/download exists: overwrite (merge for folders), skip, keep both or cancel. */
export default function TransferConflictDialog({ event }: { event: TransferConflictEvent }) {
  const { t } = useTranslation();
  const [all, setAll] = useState(false);

  const answer = (choice: ConflictChoice) => {
    useSshPrompts.getState().resolve(event.promptId);
    api.promptAnswer(event.promptId, { kind: "conflict", choice, all: choice === "cancel" ? false : all }).catch(() => {});
  };

  return (
    <Modal title={t("files.conflict_title")} onClose={() => answer("cancel")} width={480}>
      <p>{t(event.isDir ? "files.conflict_dir" : "files.conflict_file", { name: event.name })}</p>
      <label className="check">
        <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />
        <span>{t("files.apply_all")}</span>
      </label>
      <div className="actions">
        <button onClick={() => answer("cancel")}>{t("common.cancel")}</button>
        {/* the safe answer has the focus: Enter never overwrites */}
        <button onClick={() => answer("skip")} autoFocus>
          {t("files.skip")}
        </button>
        <button onClick={() => answer("keepboth")}>{t("files.keep_both")}</button>
        <button className="primary" onClick={() => answer("overwrite")}>
          {event.isDir ? t("files.merge") : t("files.overwrite")}
        </button>
      </div>
    </Modal>
  );
}
