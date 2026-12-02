import { parseQuickConnect } from "./quickConnect";

test.each([
  ["user@host", { protocol: "ssh", user: "user", host: "host", port: 22 }],
  ["user@host:2222", { protocol: "ssh", user: "user", host: "host", port: 2222 }],
  ["ssh 10.0.0.5", { protocol: "ssh", host: "10.0.0.5", port: 22 }],
  ["rdp server01", { protocol: "rdp", host: "server01", port: 3389 }],
  ["vnc pi.local:5901", { protocol: "vnc", host: "pi.local", port: 5901 }],
  ["telnet switch", { protocol: "telnet", host: "switch", port: 23 }],
  ["sftp admin@nas", { protocol: "sftp", user: "admin", host: "nas", port: 22 }],
  ["user@[fe80::1]:22", { protocol: "ssh", user: "user", host: "fe80::1", port: 22 }],
  ["  RDP  Server01  ", { protocol: "rdp", host: "Server01", port: 3389 }],
  ["web01", { protocol: "ssh", host: "web01", port: 22 }],
])("parseQuickConnect(%s)", (input, expected) => {
  expect(parseQuickConnect(input)).toEqual(expected);
});

test.each(["", "   ", "ssh", "host:99999", "rdp host:0", "a b c", "@host", "user@", "ho st", "[fe80::1", "host:abc"])(
  "parseQuickConnect rejects %j",
  (input) => {
    expect(parseQuickConnect(input)).toBeNull();
  },
);

test("serial is not offered by quick connect", () => {
  expect(parseQuickConnect("serial com3")).toBeNull();
  expect(parseQuickConnect("hyperv vm1")).toBeNull();
});
