import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import HostKeyDialog from "./HostKeyDialog";
import { api } from "../api";
import type { HostKeyChangedEvent, HostKeyQuestionEvent } from "../stores/sshPrompts";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, promptAnswer: vi.fn(async () => true) } };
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
