import CredentialDialog from "../dialogs/CredentialDialog";
import HostKeyDialog from "../dialogs/HostKeyDialog";
import RdpCertDialog from "../dialogs/RdpCertDialog";
import TransferConflictDialog from "../dialogs/TransferConflictDialog";
import { useSshPrompts } from "../stores/sshPrompts";
import { tabCommands } from "../stores/tabCommands";
import type { Tab } from "../stores/tabs";

interface Props {
  /** The tab whose questions are shown (the active one). */
  tab: Tab | undefined;
  locked: boolean;
  /** Login prompt of a session that uses a central entry. */
  sharedEntry?: { name: string; count: number } | null;
  onOpenKnownHosts?: () => void;
}

/** The oldest open question (host key, login, certificate, transfer conflict) of a tab. */
export default function PromptLayer({ tab, locked, sharedEntry, onOpenKnownHosts }: Props) {
  const prompt = useSshPrompts((s) => (tab ? s.byTab[tab.id]?.[0] : undefined));
  if (locked || !prompt || !tab) return null;
  switch (prompt.type) {
    case "credentials":
      return (
        <CredentialDialog key={prompt.promptId} event={prompt} title={tab.title} sharedEntry={sharedEntry} onDone={() => {}} />
      );
    case "rdpCertQuestion":
      return <RdpCertDialog key={prompt.promptId} event={prompt} />;
    case "transferConflict":
      return <TransferConflictDialog key={prompt.promptId} event={prompt} />;
    case "hostKeyQuestion":
    case "hostKeyChanged":
      return (
        <HostKeyDialog
          key={prompt.type === "hostKeyQuestion" ? prompt.promptId : "changed"}
          event={prompt}
          onDone={() => {
            if (prompt.type === "hostKeyChanged") useSshPrompts.getState().dismissChanged(tab.id);
          }}
          onOpenKnownHosts={onOpenKnownHosts ?? (() => {})}
          // A key a colleague put in the vault can be trusted here for SSH and SFTP only.
          trustSessionId={tab.protocol === "ssh" || tab.protocol === "sftp" ? tab.sessionId : null}
          onTrusted={() => tabCommands.send(tab.id, "reconnect")}
        />
      );
    default:
      return null;
  }
}
