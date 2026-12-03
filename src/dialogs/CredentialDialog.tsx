import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import Modal from "../components/Modal";
import { Switch } from "../components/Switch";
import { useSshPrompts, type CredentialsEvent } from "../stores/sshPrompts";

interface Props {
  event: CredentialsEvent;
  /** Which connection asks, e.g. "admin@web01". */
  title: string;
  /** The session uses a central entry: saving changes it for all its sessions. */
  sharedEntry?: { name: string; count: number } | null;
  onDone: () => void;
}

/** Password, key passphrase or the server's keyboard-interactive prompts. */
export default function CredentialDialog({ event, title, sharedEntry, onDone }: Props) {
  const { t } = useTranslation();
  const [values, setValues] = useState<string[]>(() => event.prompts.map((_, i) => event.defaults?.[i] ?? ""));
  const [save, setSave] = useState(false);

  const heading =
    event.kind === "password"
      ? t("credentials.title_password")
      : event.kind === "passphrase"
        ? t("credentials.title_passphrase")
        : event.name || t("credentials.title_interactive");

  // A password dialog with a user field (Mac sign-in): the echoed field is the user name.
  const label = (text: string, echo: boolean) => {
    if (event.kind === "interactive") return text.trim();
    if (event.kind === "password") return echo ? t("editor.username") : t("credentials.title_password");
    return t("credentials.title_passphrase");
  };

  const finish = (answer: Parameters<typeof api.promptAnswer>[1]) => {
    api.promptAnswer(event.promptId, answer).catch(() => {});
    useSshPrompts.getState().resolve(event.promptId);
    setValues((v) => v.map(() => ""));
    onDone();
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    finish({ kind: "credentials", values, save: save && event.canSave && event.kind === "password" });
  };

  return (
    <Modal title={`${heading} – ${title}`} onClose={() => finish({ kind: "cancelled" })}>
      <form className="dialog-form" onSubmit={submit}>
        <div className="form-group">
          {event.instructions && <p>{event.instructions}</p>}
          {event.attempt > 1 && <p className="warn-text">{t("credentials.attempt", { n: event.attempt })}</p>}
          {event.prompts.map((p, i) => (
            <label className="field" key={i}>
              <span>{label(p.text, p.echo)}</span>
              <input
                type={p.echo ? "text" : "password"}
                autoComplete="off"
                spellCheck={false}
                value={values[i]}
                autoFocus={i === (event.defaults?.[0] ? event.prompts.length - 1 : 0)}
                onChange={(e) => setValues((v) => v.map((x, j) => (j === i ? e.target.value : x)))}
              />
            </label>
          ))}
          {event.canSave && event.kind === "password" && (
            <Switch
              checked={save}
              onChange={setSave}
              label={
                sharedEntry
                  ? t("credentials.save_shared", { name: sharedEntry.name, count: sharedEntry.count })
                  : t("credentials.save")
              }
            />
          )}
        </div>
        <div className="actions">
          <button type="button" onClick={() => finish({ kind: "cancelled" })}>
            {t("common.cancel")}
          </button>
          <button type="submit" className="primary">
            {t("common.ok")}
          </button>
        </div>
      </form>
    </Modal>
  );
}
