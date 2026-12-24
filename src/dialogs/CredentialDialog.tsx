import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import Modal from "../components/Modal";
import { Switch } from "../components/Switch";
import { dialogText, nameText } from "../lib/dialogText";
import { useSshPrompts, type CredentialsEvent } from "../stores/sshPrompts";

interface Props {
  event: CredentialsEvent;
  /** Which connection asks: the name of the session, which a colleague can set. */
  title: string;
  /** Where the answer really goes, `user@host:port`, ready to show. */
  address?: string;
  /** The session uses a central entry: saving changes it for all its sessions. */
  sharedEntry?: { name: string; count: number } | null;
  onDone: () => void;
}

const NAME_MAX = 64;
const INSTRUCTIONS_MAX = 1000;
/** Long enough for a menu of second factors in the prompt itself. */
const PROMPT_MAX = 500;

/** Text the server sent: on one line, without hidden characters, capped. */
const serverText = (s: string | null | undefined, max: number) => dialogText((s ?? "").replace(/\s+/g, " ").trim(), max);

/** Password, key passphrase or the server's keyboard-interactive prompts. */
export default function CredentialDialog({ event, title, address, sharedEntry, onDone }: Props) {
  const { t } = useTranslation();
  const [values, setValues] = useState<string[]>(() => event.prompts.map((_, i) => event.defaults?.[i] ?? ""));
  const [save, setSave] = useState(false);

  const heading =
    event.kind === "password"
      ? t("credentials.title_password")
      : event.kind === "passphrase"
        ? t("credentials.title_passphrase")
        : t("credentials.title_interactive");
  const interactive = event.kind === "interactive";
  const name = interactive ? serverText(event.name, NAME_MAX) : "";
  const instructions = interactive ? serverText(event.instructions, INSTRUCTIONS_MAX) : "";

  // A password dialog with a user field (Mac sign-in): the echoed field is the user name.
  const label = (text: string, echo: boolean) => {
    if (interactive) return serverText(text, PROMPT_MAX);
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
          {address && <p className="muted">{t("credentials.address", { address })}</p>}
          {event.attempt > 1 && <p className="warn-text">{t("credentials.attempt", { n: event.attempt })}</p>}
          {interactive && <p className="muted">{t("credentials.from_server")}</p>}
          {name && <p className="server-text">{name}</p>}
          {instructions && <p className="server-text">{instructions}</p>}
          {event.prompts.map((p, i) => (
            <label className="field" key={i}>
              <span className={interactive ? "server-text" : undefined}>{label(p.text, p.echo)}</span>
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
                  ? t("credentials.save_shared", { name: nameText(sharedEntry.name), count: sharedEntry.count })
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
