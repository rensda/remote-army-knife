import { emptyForm, fromDetail, onProtocolChange, rdpOptions, toSessionInput, validate, vncOptions } from "./sessionForm";
import { DEFAULT_OPTIONS, DEFAULT_SERIAL, serialLabel, type SessionDetail } from "../types";

const detail: SessionDetail = {
  id: "s1",
  folderId: "f1",
  name: "web01",
  protocol: "ssh",
  host: "web01.example",
  port: 22,
  username: "admin",
  favorite: true,
  authKind: "password",
  notes: "n",
  hasPassword: true,
  hasPrivateKey: false,
  hasPassphrase: false,
  options: DEFAULT_OPTIONS,
  modifiedMs: 1000,
  modifiedBy: null,
  personal: { favorite: true, fontSize: null, insecureAck: false },
};

test("protocol change updates port only if port was still the old default", () => {
  const f = { ...emptyForm(null), protocol: "ssh" as const, port: 22 };
  expect(onProtocolChange(f, "rdp").port).toBe(3389);
  expect(onProtocolChange({ ...f, port: 2222 }, "rdp").port).toBe(2222);
});

test("protocol change away from SSH drops key/agent auth", () => {
  const f = { ...emptyForm(null), authKind: "key" as const };
  expect(onProtocolChange(f, "rdp").authKind).toBe("password");
  expect(onProtocolChange(f, "sftp").authKind).toBe("key");
});

test("advanced options round-trip through the form", () => {
  const d = { ...detail, options: { legacyAlgorithms: true, fontSize: 18, theme: "solarized" as const, charset: "iso-8859-1" as const } };
  expect(toSessionInput(fromDetail(d)).options).toEqual(d.options);
});

test("legacy toggle cleared when switching to rdp", () => {
  const f = { ...emptyForm(null), options: { ...DEFAULT_OPTIONS, legacyAlgorithms: true } };
  expect(onProtocolChange(f, "rdp").options.legacyAlgorithms).toBe(false);
  expect(onProtocolChange(f, "sftp").options.legacyAlgorithms).toBe(true);
});

test("untouched stored password is sent as null", () => {
  const input = toSessionInput({ ...fromDetail(detail), name: "renamed" });
  expect(input.auth).toEqual({ kind: "password", password: null, privateKey: null, passphrase: null, credentialId: null });
  expect(input.name).toBe("renamed");
  expect(input.id).toBe("s1");
});

test("cleared password is sent as empty string", () => {
  const input = toSessionInput({ ...fromDetail(detail), password: "" });
  expect(input.auth.password).toBe("");
});

test("new password is sent", () => {
  const input = toSessionInput({ ...emptyForm("f2"), name: "x", host: "h", password: "pw" });
  expect(input.auth.password).toBe("pw");
  expect(input.folderId).toBe("f2");
  expect(input.id).toBeNull();
});

test("empty user name is sent as null and text is trimmed", () => {
  const input = toSessionInput({ ...emptyForm(null), name: "  a ", host: " h ", username: "  " });
  expect(input.username).toBeNull();
  expect(input.name).toBe("a");
  expect(input.host).toBe("h");
});

test("validate requires name, host and a valid port", () => {
  const ok = { ...emptyForm(null), name: "a", host: "h" };
  expect(validate(ok)).toEqual({});
  expect(validate({ ...ok, name: " " })).toHaveProperty("name");
  expect(validate({ ...ok, host: "" })).toHaveProperty("host");
  expect(validate({ ...ok, port: 0 })).toHaveProperty("port");
  expect(validate({ ...ok, port: 70000 })).toHaveProperty("port");
});

describe("rdp options", () => {
  const rdpForm = (opts: Partial<typeof DEFAULT_OPTIONS> = {}) => ({
    ...onProtocolChange({ ...emptyForm(null), name: "dc", host: "dc01" }, "rdp"),
    options: { ...DEFAULT_OPTIONS, ...opts },
  });

  test("rdp_fixed_resolution_validates_even_width_and_range", () => {
    expect(validate(rdpForm({ rdpResolution: { mode: "fixed", width: 1281, height: 720 } })).rdpSize).toBe("rdp_size");
    expect(validate(rdpForm({ rdpResolution: { mode: "fixed", width: 1280, height: 150 } })).rdpSize).toBe("rdp_size");
    expect(validate(rdpForm({ rdpResolution: { mode: "fixed", width: 9000, height: 720 } })).rdpSize).toBe("rdp_size");
    expect(validate(rdpForm({ rdpResolution: { mode: "fixed", width: 1280, height: 720 } })).rdpSize).toBeUndefined();
    expect(validate(rdpForm({ rdpResolution: { mode: "fit" } })).rdpSize).toBeUndefined();
  });

  test("fixed size is not checked for other protocols", () => {
    const ssh = {
      ...emptyForm(null),
      name: "a",
      host: "b",
      options: { ...DEFAULT_OPTIONS, rdpResolution: { mode: "fixed" as const, width: 1, height: 1 } },
    };
    expect(validate(ssh).rdpSize).toBeUndefined();
  });

  test("rdp_defaults_fit_32_clipboard_on", () => {
    const o = rdpOptions(emptyForm(null).options);
    expect(o).toEqual({ resolution: { mode: "fit" }, colorDepth: 32, clipboard: true });
    expect(rdpOptions({ ...DEFAULT_OPTIONS, rdpColorDepth: 16, rdpClipboard: false }).clipboard).toBe(false);
  });
});

test("vnc_defaults", () => {
  expect(vncOptions(emptyForm(null).options)).toEqual({ quality: "high", viewOnly: false, clipboard: true, tunnel: null });
  expect(vncOptions({ ...DEFAULT_OPTIONS, vncQuality: undefined, vncTunnel: undefined }).tunnel).toBeNull();
});

describe("serial form", () => {
  test("serial sends empty host, port 0, no user and the line options", () => {
    const f = onProtocolChange({ ...emptyForm(null), name: "console", host: "old", port: 2222, username: "root" }, "serial");
    expect(validate(f)).toEqual({});
    const input = toSessionInput(f);
    expect(input).toMatchObject({ protocol: "serial", host: "", port: 0, username: null });
    expect(input.options.serial).toEqual({
      baud: 9600,
      dataBits: 8,
      parity: "none",
      stopBits: 1,
      flow: "none",
      lineEnd: "cr",
      localEcho: false,
    });
  });

  test("switching back to ssh restores the default port", () => {
    const f = onProtocolChange(onProtocolChange(emptyForm(null), "serial"), "ssh");
    expect(f.port).toBe(22);
  });

  test("line summary", () => {
    expect(serialLabel(undefined)).toBe("9600 8N1");
    expect(serialLabel({ ...DEFAULT_SERIAL, baud: 115200, dataBits: 7, parity: "even", stopBits: 2 })).toBe("115200 7E2");
    expect(serialLabel({ ...DEFAULT_SERIAL, parity: "odd" })).toBe("9600 8O1");
  });
});
