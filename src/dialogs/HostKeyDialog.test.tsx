import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import HostKeyDialog from "./HostKeyDialog";
import { api } from "../api";
import type { HostKeyChangedEvent, HostKeyQuestionEvent } from "../stores/sshPrompts";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, promptAnswer: vi.fn(async () => true), sessionTrustKey: vi.fn(async () => true) } };
});

const question: HostKeyQuestionEvent = {
  type: "hostKeyQuestion",
  promptId: 7,
  host: "web01",
  port: 22,
  algorithm: "ssh-ed25519",
  fingerprint: "SHA256:abcdef",
  otherAlgorithmsKnown: false,
};

const changed: HostKeyChangedEvent = {
  type: "hostKeyChanged",
  host: "web01",
  port: 22,
  oldFingerprint: "SHA256:old",
  newFingerprint: "SHA256:new",
};

beforeEach(() => vi.clearAllMocks());

test("unknown host key: trust sends answer", async () => {
  const onDone = vi.fn();
  render(<HostKeyDialog event={question} onDone={onDone} onOpenKnownHosts={() => {}} />);
  expect(screen.getByText("SHA256:abcdef")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Trust and connect" }));
  expect(api.promptAnswer).toHaveBeenCalledWith(7, { kind: "hostKey", trust: true });
  expect(onDone).toHaveBeenCalled();
});

test("unknown host key: cancel is the default focus and rejects", async () => {
  render(<HostKeyDialog event={question} onDone={() => {}} onOpenKnownHosts={() => {}} />);
  const cancel = screen.getByRole("button", { name: "Cancel" });
  expect(cancel).toHaveFocus();
  await userEvent.click(cancel);
  expect(api.promptAnswer).toHaveBeenCalledWith(7, { kind: "hostKey", trust: false });
});

test("other key type known shows a warning", () => {
  render(<HostKeyDialog event={{ ...question, otherAlgorithmsKnown: true }} onDone={() => {}} onOpenKnownHosts={() => {}} />);
  expect(screen.getByText(/different type of key is already known/)).toBeInTheDocument();
});

test("changed host key offers no way to connect", async () => {
  const onOpen = vi.fn();
  render(<HostKeyDialog event={changed} onDone={() => {}} onOpenKnownHosts={onOpen} />);
  expect(screen.getByText("SHA256:old")).toBeInTheDocument();
  expect(screen.getByText("SHA256:new")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /connect/i })).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Open known hosts…" }));
  expect(onOpen).toHaveBeenCalled();
  expect(api.promptAnswer).not.toHaveBeenCalled();
});

test("host_key_dialog_names_the_colleague", () => {
  render(
    <HostKeyDialog event={{ ...changed, changedBy: "kollege@pc2" }} onDone={() => {}} onOpenKnownHosts={() => {}} trustSessionId={null} />,
  );
  expect(screen.getByText("Changed in the vault by kollege@pc2.")).toBeInTheDocument();
  // no session to trust for (e.g. the tunnel of a VNC tab): no "Trust"
  expect(screen.queryByRole("button", { name: "Trust" })).not.toBeInTheDocument();
});

test("a deleted vault entry is worded as unknown", () => {
  render(<HostKeyDialog event={{ ...changed, changedBy: "?" }} onDone={() => {}} onOpenKnownHosts={() => {}} />);
  expect(screen.getByText(/author unknown or entry deleted/)).toBeInTheDocument();
});

test("a plain changed key (server changed) has no colleague line and no Trust", () => {
  render(<HostKeyDialog event={changed} onDone={() => {}} onOpenKnownHosts={() => {}} trustSessionId="s1" />);
  expect(screen.queryByText(/Changed in the vault/)).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Trust" })).not.toBeInTheDocument();
});

test("Trust asks the core for the new fingerprint and reconnects only when it said yes", async () => {
  const onDone = vi.fn();
  const onTrusted = vi.fn();
  vi.mocked(api.sessionTrustKey).mockResolvedValueOnce(false).mockResolvedValueOnce(true);
  render(
    <HostKeyDialog
      event={{ ...changed, changedBy: "kollege@pc2" }}
      onDone={onDone}
      onOpenKnownHosts={() => {}}
      trustSessionId="s1"
      onTrusted={onTrusted}
    />,
  );
  await userEvent.click(screen.getByRole("button", { name: "Trust" }));
  expect(api.sessionTrustKey).toHaveBeenCalledWith("s1", "SHA256:new");
  expect(onTrusted).not.toHaveBeenCalled();
  await userEvent.click(screen.getByRole("button", { name: "Trust" }));
  await vi.waitFor(() => expect(onTrusted).toHaveBeenCalled());
  expect(onDone).toHaveBeenCalled();
});

test("host_is_shown_in_full_without_hidden_characters", () => {
  const host = "fileserver01.corp.example.com.backup-node-07.eu-central.storage.attacker.tld";
  const { unmount } = render(
    <HostKeyDialog event={{ ...changed, host: `${host}\u2028\u202E`, changedBy: "kollege@pc2" }} onDone={() => {}} onOpenKnownHosts={() => {}} />,
  );
  let text = screen.getByRole("dialog").textContent ?? "";
  expect(text).toContain(`${host}:22`);
  expect(text).not.toMatch(/[\u2028\u202E]/);
  unmount();
  render(<HostKeyDialog event={{ ...question, host: `${host}\u2029` }} onDone={() => {}} onOpenKnownHosts={() => {}} />);
  text = screen.getByRole("dialog").textContent ?? "";
  expect(text).toContain(`${host}:22`);
  expect(text).not.toContain("\u2029");
});

test("fingerprints_are_shown_without_hidden_characters", () => {
  render(<HostKeyDialog event={{ ...changed, oldFingerprint: "SHA256:AA\u202EBB" }} onDone={() => {}} onOpenKnownHosts={() => {}} />);
  expect(screen.getByText("SHA256:AABB")).toBeInTheDocument();
  expect(screen.getByRole("dialog").textContent).not.toContain("\u202E");
});
