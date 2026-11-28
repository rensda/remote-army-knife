import { emptyForm, fromDetail, onProtocolChange, toSessionInput, validate } from "./sessionForm";
import { DEFAULT_OPTIONS, type SessionDetail } from "../types";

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
  expect(input.auth).toEqual({ kind: "password", password: null, privateKey: null, passphrase: null });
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
