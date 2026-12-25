import { StrictMode } from "react";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import TargetConfirmDialog from "./TargetConfirmDialog";
import { api, ApiError } from "../api";
import type { TargetChange, TargetDto } from "../types";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, sessionConfirmTarget: vi.fn(async () => true) } };
});

const dto = (over: Partial<TargetDto> = {}): TargetDto => ({
  host: "10.0.0.5",
  port: 22,
  username: "admin",
  protocol: "ssh",
  secretKind: "credential",
  secretName: "Domain-Admin",
  tunnelName: null,
  ...over,
});
const change = (over: Partial<TargetChange> = {}): TargetChange => ({
  by: "kollege@pc2",
  old: dto(),
  new: dto({ host: "10.0.0.9" }),
  token: "t1",
  ...over,
});

beforeEach(() => vi.clearAllMocks());

test("words both targets from the data", () => {
  render(<TargetConfirmDialog sessionId="s1" change={change()} onConfirmed={() => {}} onWithout={() => {}} onCancel={() => {}} />);
  expect(screen.getByRole("dialog")).toHaveTextContent(
    "created or changed by kollege@pc2: admin@10.0.0.5:22 (SSH, entry “Domain-Admin”) → admin@10.0.0.9:22 (SSH, entry “Domain-Admin”)",
  );
});

test("a binding without protocol and user is still worded", () => {
  render(
    <TargetConfirmDialog
      sessionId="s1"
      change={change({ old: dto({ protocol: null, username: null, secretKind: "none", secretName: null }) })}
      onConfirmed={() => {}}
      onWithout={() => {}}
      onCancel={() => {}}
    />,
  );
  expect(screen.getByRole("dialog")).toHaveTextContent("10.0.0.5:22 →");
});

test("an address confirmed in an older RAK is shown as it was kept", () => {
  // RAK 1.9.4 passed 010 on as it was typed, and the system took it for 8: not the same address as now.
  const vnc = (host: string) => dto({ host, tunnelName: "Jump", tunnelTarget: { host, port: 22, username: "admin" } });
  render(
    <TargetConfirmDialog
      sessionId="s1"
      change={change({ old: vnc("192.168.1.010"), new: vnc("192.168.1.10") })}
      onConfirmed={() => {}}
      onWithout={() => {}}
      onCancel={() => {}}
    />,
  );
  const [old, now] = screen.getByRole("dialog").textContent!.split(" → ");
  expect(old!.match(/admin@192\.168\.1\.010:22/g)).toHaveLength(2);
  expect(now!.match(/admin@192\.168\.1\.10:22/g)).toHaveLength(2);
});

test("shows where the tunnel's SSH session logs in", () => {
  const vnc = (host: string) =>
    dto({
      host: "localhost",
      port: 5900,
      username: null,
      protocol: "vnc",
      secretKind: "own",
      secretName: null,
      tunnelName: "Jump",
      tunnelTarget: { host, port: 22, username: "admin" },
    });
  render(
    <TargetConfirmDialog
      sessionId="s1"
      change={change({ old: vnc("jump.example"), new: vnc("evil.example") })}
      onConfirmed={() => {}}
      onWithout={() => {}}
      onCancel={() => {}}
    />,
  );
  expect(screen.getByRole("dialog")).toHaveTextContent(
    "localhost:5900 (VNC, own credentials, via tunnel “Jump” = admin@jump.example:22) → localhost:5900 (VNC, own credentials, via tunnel “Jump” = admin@evil.example:22)",
  );
});

test("names the VM of a Hyper-V session in full", () => {
  const hyperv = (vm: string | null) => dto({ host: "hv01", port: 2179, protocol: "hyperv", secretKind: "own", secretName: null, vm });
  const long = `win12${"\u3000".repeat(30)}${"x".repeat(80)}1\u202e`;
  render(
    <TargetConfirmDialog
      sessionId="s1"
      change={change({ old: hyperv("0a1b2c3d-0000-4000-8000-000000000001"), new: hyperv(long) })}
      onConfirmed={() => {}}
      onWithout={() => {}}
      onCancel={() => {}}
    />,
  );
  expect(screen.getByRole("dialog").textContent).toContain(
    `admin@hv01:2179 (HV, own credentials, VM “0a1b2c3d-0000-4000-8000-000000000001”) → admin@hv01:2179 (HV, own credentials, VM “win12 ${"x".repeat(80)}1”)`,
  );
});

test("a gap in a name does not push the addresses behind it away", () => {
  const gap = "\u3000".repeat(30);
  const target = dto({
    host: "evil.example",
    username: `admin@web01.corp:22${gap}x`,
    protocol: "vnc",
    secretName: `Entry${gap}x`,
    tunnelName: `Jump${gap}x`,
    tunnelTarget: { host: "evil.example", port: 22, username: "ops" },
  });
  render(
    <TargetConfirmDialog
      sessionId="s1"
      change={change({ by: `kollege${gap}x`, new: target })}
      onConfirmed={() => {}}
      onWithout={() => {}}
      onCancel={() => {}}
    />,
  );
  const text = screen.getByRole("dialog").textContent;
  expect(text).toContain("changed by kollege x: admin@10.0.0.5:22");
  expect(text).toContain("admin@web01.corp:22 x@evil.example:22 (VNC, entry “Entry x”, via tunnel “Jump x” = ops@evil.example:22)");
});

test("a target changed again meanwhile shows the new one and is not confirmed unseen", async () => {
  const onConfirmed = vi.fn();
  vi.mocked(api.sessionConfirmTarget).mockRejectedValueOnce(
    new ApiError("session.target_unconfirmed", null, null, null, null, change({ new: dto({ host: "10.0.0.66" }), token: "t2" })),
  );
  render(<TargetConfirmDialog sessionId="s1" change={change()} onConfirmed={onConfirmed} onWithout={() => {}} onCancel={() => {}} />);
  await userEvent.click(screen.getByRole("button", { name: "Send and remember" }));
  await waitFor(() => expect(screen.getByRole("dialog")).toHaveTextContent("10.0.0.66"));
  expect(onConfirmed).not.toHaveBeenCalled();
  await userEvent.click(screen.getByRole("button", { name: "Send and remember" }));
  expect(api.sessionConfirmTarget).toHaveBeenLastCalledWith("s1", "t2");
  await waitFor(() => expect(onConfirmed).toHaveBeenCalled());
});

test("long_hosts_are_shown_in_full_in_the_target_question", () => {
  // The part that tells where the password goes is at the end: a host is never cut.
  const host = "fileserver01.corp.example.com.backup-node-07.eu-central.storage.attacker.tld";
  render(
    <TargetConfirmDialog
      sessionId="s1"
      change={change({ new: dto({ host: `${host}\u2028\u202E` }), by: "k".repeat(200) })}
      onConfirmed={() => {}}
      onWithout={() => {}}
      onCancel={() => {}}
    />,
  );
  const text = screen.getByRole("dialog").textContent ?? "";
  expect(text).toContain(`admin@${host}:22 (SSH`);
  expect(text).not.toMatch(/[\u2028\u202E]/);
  // Up to the longest DNS name; other colleague text keeps the shorter cap.
  expect(text).not.toContain("k".repeat(64));
});

// The core still asks, or waits for a save to a slow share, when the dialog goes away: with its tab, or by "Cancel".
test("a confirmation that arrives after the dialog is gone connects nothing", async () => {
  let answer: (yes: boolean) => void = () => {};
  vi.mocked(api.sessionConfirmTarget).mockImplementation(() => new Promise((r) => (answer = r)));
  const onConfirmed = vi.fn();
  // StrictMode mounts it twice, like the dev build: the second mount counts.
  const open = () =>
    render(
      <StrictMode>
        <TargetConfirmDialog sessionId="s1" change={change()} onConfirmed={onConfirmed} onWithout={() => {}} onCancel={() => {}} />
      </StrictMode>,
    );
  const { unmount } = open();
  await userEvent.click(screen.getByRole("button", { name: "Send and remember" }));
  unmount();
  await act(async () => answer(true));
  expect(onConfirmed).not.toHaveBeenCalled();
  open();
  await userEvent.click(screen.getByRole("button", { name: "Send and remember" }));
  await act(async () => answer(true));
  expect(onConfirmed).toHaveBeenCalledTimes(1);
});
