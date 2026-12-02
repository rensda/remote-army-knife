import { useEffect, useRef } from "react";

/** Commands the tab context menu sends to the component of one tab. */
export type TabCommand =
  | "disconnect"
  | "reconnect"
  | "ctrlAltDel"
  | "fullscreen"
  | "recordStart"
  | "recordStop"
  | "saveFontSize"
  | "sendBreak"
  | "sendPassword";

type Listener = (cmd: TabCommand) => void;
const listeners = new Map<string, Set<Listener>>();

export const tabCommands = {
  send(tabId: string, cmd: TabCommand) {
    listeners.get(tabId)?.forEach((l) => l(cmd));
  },
  subscribe(tabId: string, l: Listener): () => void {
    let set = listeners.get(tabId);
    if (!set) listeners.set(tabId, (set = new Set()));
    set.add(l);
    return () => {
      set.delete(l);
      if (set.size === 0) listeners.delete(tabId);
    };
  },
};

/** Run `handler` for the commands of `tabId` while the component is mounted. */
export function useTabCommand(tabId: string, handler: Listener) {
  const current = useRef(handler);
  current.current = handler;
  useEffect(() => tabCommands.subscribe(tabId, (c) => current.current(c)), [tabId]);
}
