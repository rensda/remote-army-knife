import { api, ApiError } from "../../api";

/** `acknowledged` is for Telnet only, the others leave it out. */
type ConnectArgs = Parameters<typeof api.telnetConnect>[0];

/** The core commands behind one terminal tab (SSH, Telnet and serial share the terminal). */
export interface TerminalBackend {
  connect(args: ConnectArgs): Promise<void>;
  input(tabId: string, data: string): Promise<void>;
  resize(tabId: string, cols: number, rows: number): Promise<void>;
  ack(tabId: string, bytes: number): Promise<void>;
  close(tabId: string): Promise<void>;
}

export function terminalBackend(protocol: "ssh" | "telnet" | "serial"): TerminalBackend {
  if (protocol === "serial") {
    return {
      // a serial line always belongs to a stored session (no quick connect)
      connect: (a) =>
        a.sessionId
          ? api.serialConnect({ tabId: a.tabId, sessionId: a.sessionId, cols: a.cols, rows: a.rows, data: a.data, events: a.events })
          : Promise.reject(new ApiError("session.not_found")),
      input: (id, d) => api.serialInput(id, d),
      // no window size on a serial line
      resize: () => Promise.resolve(),
      ack: (id, b) => api.serialAck(id, b),
      close: (id) => api.serialClose(id),
    };
  }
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
