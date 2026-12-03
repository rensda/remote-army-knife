import { describe, expect, it } from "vitest";
import { serialErrorAction } from "./serialPort";

describe("serialErrorAction", () => {
  it("asks for a port only once per pick", () => {
    expect(serialErrorAction("serial.port_needed", false)).toBe("ask");
    expect(serialErrorAction("serial.port_needed", true)).toBe("ask");
    expect(serialErrorAction("serial.not_found", false)).toBe("ask");
    expect(serialErrorAction("serial.not_found", true)).toBe("fail");
    expect(serialErrorAction("serial.busy", false)).toBe("fail");
  });
});
