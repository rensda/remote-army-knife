import { scancodeFor } from "./scancodes";

describe("scancodeFor", () => {
  it("letters_digits_and_modifiers", () => {
    expect(scancodeFor("KeyA")).toBe(0x1e);
    expect(scancodeFor("KeyZ")).toBe(0x2c);
    expect(scancodeFor("Digit1")).toBe(0x02);
    expect(scancodeFor("Digit0")).toBe(0x0b);
    expect(scancodeFor("ShiftLeft")).toBe(0x2a);
    expect(scancodeFor("ControlLeft")).toBe(0x1d);
    expect(scancodeFor("AltLeft")).toBe(0x38);
    expect(scancodeFor("F1")).toBe(0x3b);
    expect(scancodeFor("F12")).toBe(0x58);
  });

  it("extended_keys_have_e0_prefix", () => {
    expect(scancodeFor("ArrowLeft")).toBe(0xe04b);
    expect(scancodeFor("ControlRight")).toBe(0xe01d);
    expect(scancodeFor("AltRight")).toBe(0xe038);
    expect(scancodeFor("NumpadEnter")).toBe(0xe01c);
    expect(scancodeFor("Delete")).toBe(0xe053);
    expect(scancodeFor("MetaLeft")).toBe(0xe05b);
  });

  it("intl_backslash_is_0x56", () => {
    expect(scancodeFor("IntlBackslash")).toBe(0x56);
  });

  it("numpad_keys", () => {
    expect(scancodeFor("Numpad0")).toBe(0x52);
    expect(scancodeFor("NumpadMultiply")).toBe(0x37);
    expect(scancodeFor("NumpadDivide")).toBe(0xe035);
    expect(scancodeFor("NumLock")).toBe(0x45);
  });

  it("unknown_code_is_undefined", () => {
    expect(scancodeFor("Fn")).toBeUndefined();
    expect(scancodeFor("")).toBeUndefined();
    expect(scancodeFor("toString")).toBeUndefined();
  });
});
