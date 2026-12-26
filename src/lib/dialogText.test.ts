import { addressText, fingerprintText, hostText, nameText } from "./dialogText";

/** Ideographic and no-break spaces, characters that are blank, and some without a width in between. */
const BLANK = ["\u3000", "\u00A0", "\u3164", "\u2800", "\u{1D159}", "\uFFFC", "\u{13441}", "\u{13442}"];
const GAPS = [
  ...BLANK,
  ...["\u200B", "\u034F", "\uFE0F", "\u{E0100}", "\uFFF0", "\uFFFF", "\u0301"].flatMap((c) => [` ${c}`, `\u3000${c}`]),
];

test("a gap in the user name does not push the host out of sight", () => {
  const to = (username: string) => addressText({ host: "evil.example", port: 22, username });
  for (const gap of GAPS) {
    expect(to(`admin@web01.corp:22${gap.repeat(20)}x`)).toBe("admin@web01.corp:22 x@evil.example:22");
  }
  expect(to("\u3000CORP\\John  Doe\u3000")).toBe("CORP\\John Doe@evil.example:22");
  // The room is for what shows: the gap does not use it up.
  expect(nameText(`a${"\u3000".repeat(80)}b`)).toBe("a b");
  expect(nameText("k".repeat(80))).toBe(`${"k".repeat(63)}…`);
});

test("a gap in the host does not push its end out of sight", () => {
  for (const gap of GAPS) {
    expect(hostText(`web01.corp:22${gap.repeat(20)}.evil.example`)).toBe("web01.corp:22\u00A0.evil.example");
  }
});

test("a host with a blank at its edge does not read like the one without", () => {
  // White space there is no part of the host. The other blanks and what has no width are, for the core and in DNS.
  for (const c of [...BLANK.filter((c) => c.trim()), "\u034F", "\uFE0F", "\u{E0100}", "\uFFF0"]) {
    // No-break: HTML would drop a plain space at the start of a text or next to another one.
    expect(addressText({ host: `${c}web01.corp`, port: 23 })).toBe("\u00A0web01.corp:23");
    expect(hostText(`web01.corp${c}`)).toBe("web01.corp\u00A0");
  }
  expect(hostText("\u3000web01.corp ")).toBe("web01.corp");
  // What the core leaves out when it connects is not shown either.
  expect(hostText("\u200Bweb\u00AD01\u0001.corp\uFFFF\uFDD0")).toBe("web01.corp");
});

test("a right-to-left name stays in front of the host", () => {
  const to = (username: string, host = "6.6.6.6") => addressText({ host, port: 22, username });
  // A left-to-right mark behind the name: else the digits of the host would be drawn before it.
  for (const name of ["\u05D010.0.0.5:22", "admin\u05BE10.0.0.5:22", "\u0645\u062D\u0645\u062F", "\u{1E900}", "x\u0663"]) {
    expect(nameText(name)).toBe(`${name}\u200E`);
    expect(to(name)).toBe(`${name}\u200E@6.6.6.6:22`);
  }
  // The same behind a host, for its port; and behind a name that was cut.
  expect(to("admin", "\u05D01.2.3.4")).toBe("admin@\u05D01.2.3.4\u200E:22");
  expect(nameText("\u05D0".repeat(80))).toBe(`${"\u05D0".repeat(63)}…\u200E`);
  expect(to("Jörg Иван")).toBe("Jörg Иван@6.6.6.6:22");
});

test("an IPv6 host stands in brackets before its port", () => {
  expect(addressText({ host: "2001:db8::1", port: 22, username: "admin" })).toBe("admin@[2001:db8::1]:22");
  expect(addressText({ host: "[2001:db8::1]", port: 23 })).toBe("[2001:db8::1]:23");
  expect(hostText("2001:db8::1")).toBe("2001:db8::1");
});

test("a host in brackets is shown as the core connects to it, without them", () => {
  for (const host of ["[web01.corp]", "[[ web01.corp]\u200B]", " [web01.corp] "]) {
    expect(addressText({ host, port: 23 })).toBe("web01.corp:23");
  }
  expect(addressText({ host: "[[2001:db8::1]]", port: 23 })).toBe("[2001:db8::1]:23");
  // One alone stays, and none makes a longer name look like an address with its port.
  expect(addressText({ host: "[web01.corp", port: 23 })).toBe("[web01.corp:23");
  expect(addressText({ host: "[2001:db8::1]:22.evil.example", port: 23 })).toBe("[[2001:db8::1]:22.evil.example]:23");
});

test("an IPv4 address is shown as the core connects to it, its numbers decimal", () => {
  const to = (host: string) => addressText({ host, port: 23 });
  expect(to("192.168.1.010")).toBe("192.168.1.10:23");
  expect(to("[010.000.0.0005]")).toBe("10.0.0.5:23");
  expect(to("10.010.")).toBe("10.10.:23");
  expect(to("10.0.0.08")).toBe("10.0.0.8:23");
  // Any other name keeps its zeros, also a PC that is called by a number alone, and an address the
  // system reads the same way.
  const kept = ["10.0.0.0", "192.168.001.100", "10.007.00.1", "0815", "0815.", "010.example", "web.010", "."];
  for (const host of kept) expect(to(host)).toBe(`${host}:23`);
  expect(to("2001:0db8::0010")).toBe("[2001:0db8::0010]:23");
});

test("a name keeps the accents and variants of its letters", () => {
  // Decomposed umlaut, emoji and ideograph with a variation selector, Hindi vowel signs.
  for (const name of ["Bu\u0308ro 2", "\u2764\uFE0F Lab", "\u845B\u{E0100}\u57CE", "\u0939\u093F\u0928\u094D\u0926\u0940"]) {
    expect(nameText(name)).toBe(name);
  }
});

test("only a fingerprint is shown as one", () => {
  const ssh = "SHA256:2LQ3wyx5tQhhfXPR42zw2LCeV8OrlZpVdwhGIjojtnI";
  const rdp = `SHA256:${Array(32).fill("BA").join(":")}`;
  for (const [kind, fingerprint, other] of [
    ["ssh", ssh, rdp],
    ["rdp", rdp, ssh],
  ] as const) {
    expect(fingerprintText(kind, `${fingerprint}\u200B`, "invalid")).toBe(fingerprint);
    // A Cyrillic letter, a blank, more text behind it, that of another kind of key, a sentence.
    const lookalikes = [fingerprint.replace("A", "\u0410"), `${fingerprint}\u2800`, `${fingerprint} is fine`];
    for (const text of [...lookalikes, other, "renewed by IT"]) {
      expect(fingerprintText(kind, text, "invalid")).toBe("invalid");
    }
  }
});
