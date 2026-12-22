import { render, screen, waitFor } from "@testing-library/react";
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
