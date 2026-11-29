import { terminalBackend } from "./backend";
import { api } from "../../api";

vi.mock("../../api", async (orig) => {
  const real = await orig<typeof import("../../api")>();
  const names = ["Connect", "Input", "Resize", "Ack", "Close"];
  const mocks: Record<string, unknown> = {};
  for (const p of ["ssh", "telnet"]) for (const n of names) mocks[`${p}${n}`] = vi.fn(async () => {});
  return { ...real, api: { ...real.api, ...mocks } };
});

beforeEach(() => vi.clearAllMocks());

test("ssh backend calls ssh commands, telnet backend telnet commands", async () => {
  for (const [p, other] of [
    ["ssh", "telnet"],
    ["telnet", "ssh"],
  ] as const) {
    vi.clearAllMocks();
    const b = terminalBackend(p);
    const args = { tabId: "t", sessionId: null, quick: null, cols: 80, rows: 24 } as never;
    await b.connect(args);
    await b.input("t", "x");
    await b.resize("t", 100, 30);
    await b.ack("t", 5);
    await b.close("t");
    expect(api[`${p}Connect`]).toHaveBeenCalledWith(args);
    expect(api[`${p}Input`]).toHaveBeenCalledWith("t", "x");
    expect(api[`${p}Resize`]).toHaveBeenCalledWith("t", 100, 30);
    expect(api[`${p}Ack`]).toHaveBeenCalledWith("t", 5);
    expect(api[`${p}Close`]).toHaveBeenCalledWith("t");
    expect(api[`${other}Input`]).not.toHaveBeenCalled();
  }
});
