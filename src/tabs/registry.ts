import type { FC } from "react";
import type { Tab } from "../stores/tabs";
import type { Protocol } from "../types";
import FileTab from "./FileTab";
import PlaceholderTab from "./PlaceholderTab";
import RdpTab from "./RdpTab";
import TerminalTab from "./TerminalTab";

/** Which component renders a tab of each protocol. Later plans replace the placeholders. */
export const tabRenderers: Record<Protocol, FC<{ tab: Tab }>> = {
  ssh: TerminalTab,
  sftp: FileTab,
  telnet: TerminalTab,
  rdp: RdpTab,
  vnc: PlaceholderTab,
};
