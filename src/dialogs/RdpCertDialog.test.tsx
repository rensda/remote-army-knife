import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import RdpCertDialog from "./RdpCertDialog";
import { api } from "../api";
import { useSshPrompts, type RdpCertQuestionEvent } from "../stores/sshPrompts";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, promptAnswer: vi.fn(async () => true) } };
});

const unknown: RdpCertQuestionEvent = {
  type: "rdpCertQuestion",
  promptId: 7,
  host: "dc01",
  port: 3389,
  fingerprint: "SHA256:AA:BB",
  oldFingerprint: null,
  nameMismatch: false,
};

beforeEach(() => {
  vi.clearAllMocks();
  useSshPrompts.setState({ byTab: { t1: [unknown] } });
});

test("unknown_shows_fingerprint_and_trust_button", async () => {
  render(<RdpCertDialog event={unknown} />);
  expect(screen.getByRole("dialog")).toHaveTextContent("Unknown certificate");
  expect(screen.getByText("SHA256:AA:BB")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Trust and connect" }));
  expect(api.promptAnswer).toHaveBeenCalledWith(7, { kind: "hostKey", trust: true });
  expect(useSshPrompts.getState().forTab("t1")).toEqual([]);
});

test("changed_shows_both_fingerprints_and_defaults_to_cancel", async () => {
  render(<RdpCertDialog event={{ ...unknown, oldFingerprint: "SHA256:OLD" }} />);
  expect(screen.getByRole("dialog")).toHaveTextContent("Certificate has changed");
  expect(screen.getByText("SHA256:OLD")).toBeInTheDocument();
  expect(screen.getByText("SHA256:AA:BB")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Cancel" })).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  expect(api.promptAnswer).toHaveBeenCalledWith(7, { kind: "hostKey", trust: false });
});

test("escape_answers_false", async () => {
  render(<RdpCertDialog event={unknown} />);
  await userEvent.keyboard("{Escape}");
  expect(api.promptAnswer).toHaveBeenCalledWith(7, { kind: "hostKey", trust: false });
});

test("name_mismatch_explains_the_wrong_name", () => {
  render(<RdpCertDialog event={{ ...unknown, nameMismatch: true }} />);
  expect(screen.getByRole("dialog")).toHaveTextContent("issued for a different name");
});

test("no_mismatch_text_for_an_unknown_issuer", () => {
  render(<RdpCertDialog event={unknown} />);
  expect(screen.getByRole("dialog")).not.toHaveTextContent("issued for a different name");
});

test("rdp certificate a colleague put in the vault names the colleague", () => {
  render(<RdpCertDialog event={{ ...unknown, oldFingerprint: "SHA256:OLD", changedBy: "kollege@pc2" }} />);
  expect(screen.getByText("Changed in the vault by kollege@pc2.")).toBeInTheDocument();
});

test("host_is_shown_in_full_without_hidden_characters", () => {
  const host = "dc01.corp.example.com.backup-node-07.eu-central.storage.attacker.tld";
  render(<RdpCertDialog event={{ ...unknown, host: `${host}\u2028\u202E`, oldFingerprint: "SHA256:OLD", nameMismatch: true }} />);
  const text = screen.getByRole("dialog").textContent ?? "";
  expect(text).toContain(`${host}:3389`);
  expect(text).not.toMatch(/[\u2028\u202E]/);
});

test("fingerprints_are_shown_without_hidden_characters", () => {
  render(<RdpCertDialog event={{ ...unknown, oldFingerprint: "SHA256:AA\u202EBB" }} />);
  expect(screen.getByText("SHA256:AABB")).toBeInTheDocument();
  expect(screen.getByRole("dialog").textContent).not.toContain("\u202E");
});
