import { api } from "../../api";

type ConnectArgs = Parameters<typeof api.sshConnect>[0];

/** The core commands behind one terminal tab (SSH and Telnet share the terminal). */
export interface TerminalBackend {
  connect(args: ConnectArgs): Promise<void>;
  input(tabId: string, data: string): Promise<void>;
  resize(tabId: string, cols: number, rows: number): Promise<void>;
  ack(tabId: string, bytes: number): Promise<void>;
  close(tabId: string): Promise<void>;
}

export function terminalBackend(protocol: "ssh" | "telnet"): TerminalBackend {
  if (protocol === "telnet") {
    return {
      connect: (a) => api.telnetConnect(a),
      input: (id, d) => api.telnetInput(id, d),
      resize: (id, c, r) => api.telnetResize(id, c, r),
      ack: (id, b) => api.telnetAck(id, b),
      close: (id) => api.telnetClose(id),
    };
  }
  return {
    connect: (a) => api.sshConnect(a),
    input: (id, d) => api.sshInput(id, d),
    resize: (id, c, r) => api.sshResize(id, c, r),
    ack: (id, b) => api.sshAck(id, b),
    close: (id) => api.sshClose(id),
  };
}
