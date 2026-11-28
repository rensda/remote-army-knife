import type { FC } from "react";
import type { Tab } from "../stores/tabs";
import type { Protocol } from "../types";
import PlaceholderTab from "./PlaceholderTab";
import TerminalTab from "./TerminalTab";

/** Which component renders a tab of each protocol. Later plans replace the placeholders. */
export const tabRenderers: Record<Protocol, FC<{ tab: Tab }>> = {
  ssh: TerminalTab,
  sftp: PlaceholderTab,
  telnet: PlaceholderTab,
  rdp: PlaceholderTab,
  vnc: PlaceholderTab,
};
