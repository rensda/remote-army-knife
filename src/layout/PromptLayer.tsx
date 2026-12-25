import { useState } from "react";
import { useTranslation } from "react-i18next";
import CredentialDialog from "../dialogs/CredentialDialog";
import HostKeyDialog from "../dialogs/HostKeyDialog";
import TransferConflictDialog from "../dialogs/TransferConflictDialog";
import { addressText } from "../lib/dialogText";
import { useOpenModals } from "../stores/openModals";
import { useSshPrompts, type PromptEvent } from "../stores/sshPrompts";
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

const promptKey = (tabId: string, p: PromptEvent) => ("promptId" in p ? `${p.promptId}` : `changed:${tabId}`);

/**
 * The oldest open question (login, changed host key, transfer conflict) of a tab. A new host key
 * or RDP certificate is asked by the core in a native dialog, not here.
 *
 * The server chooses when it asks, and the question takes the keyboard. So a new question waits
 * while another dialog is open: the rest of a master password typed there must not go to the
 * server. A question already on screen stays.
 */
export default function PromptLayer({ tab, locked, sharedEntry, onOpenKnownHosts }: Props) {
  const { t } = useTranslation();
  const prompt = useSshPrompts((s) => (tab ? s.byTab[tab.id]?.[0] : undefined));
  const noModal = useOpenModals((s) => s.openModals === 0);
  const [shown, setShown] = useState<string | null>(null);
  const key = locked || !prompt || !tab ? null : promptKey(tab.id, prompt);
  const next = key !== null && (key === shown || noModal) ? key : null;
  if (next !== shown) setShown(next);
  if (next === null || !prompt || !tab) return null;
  switch (prompt.type) {
    case "credentials": {
      const { target, tunnelTarget, vm } = tab.info ?? {};
      const through = tunnelTarget ? ` (${t("targetConfirm.tunnel", { name: tunnelTarget })})` : "";
      const onHost = vm ? ` (${t("targetConfirm.vm", { name: vm })})` : "";
      return (
        <CredentialDialog
          key={prompt.promptId}
          event={prompt}
          title={tab.title}
          address={prompt.address ? addressText(prompt.address) : target && target + through + onHost}
          sharedEntry={sharedEntry}
          onDone={() => {}}
        />
      );
    }
    case "transferConflict":
      return <TransferConflictDialog key={prompt.promptId} event={prompt} />;
    case "hostKeyChanged":
      return (
        <HostKeyDialog
          key="changed"
          event={prompt}
          onDone={() => useSshPrompts.getState().dismissChanged(tab.id)}
          onOpenKnownHosts={onOpenKnownHosts ?? (() => {})}
          // A key a colleague put in the vault can be trusted here: for the session the key
          // belongs to (SSH, SFTP), or for the SSH session a VNC tab tunnels through.
          trustSessionId={prompt.tunnelSessionId ?? (tab.protocol === "ssh" || tab.protocol === "sftp" ? tab.sessionId : null)}
          onTrusted={() => tabCommands.send(tab.id, "reconnect")}
        />
      );
    default:
      return null;
  }
}
