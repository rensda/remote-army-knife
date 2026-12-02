import type { FC } from "react";
import type { Tab } from "../stores/tabs";
import type { Protocol } from "../types";
import FileTab from "./FileTab";
import RdpTab from "./RdpTab";
import TerminalTab from "./TerminalTab";
import VncTab from "./VncTab";

/** Which component renders a tab of each protocol. */
export const tabRenderers: Record<Protocol, FC<{ tab: Tab }>> = {
  ssh: TerminalTab,
  sftp: FileTab,
  telnet: TerminalTab,
  rdp: RdpTab,
  vnc: VncTab,
  serial: TerminalTab,
  // A Hyper-V console is RDP to the host with the VM named in the preconnection PDU.
  hyperv: RdpTab,
};
