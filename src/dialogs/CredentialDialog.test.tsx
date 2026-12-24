import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import CredentialDialog from "./CredentialDialog";
import { api } from "../api";
import type { CredentialsEvent } from "../stores/sshPrompts";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, promptAnswer: vi.fn(async () => true) } };
});

const pw = (over: Partial<CredentialsEvent> = {}): CredentialsEvent => ({
  type: "credentials",
  promptId: 3,
  kind: "password",
  prompts: [{ text: "", echo: false }],
  attempt: 1,
  canSave: true,
  ...over,
});

beforeEach(() => vi.clearAllMocks());

test("credential dialog sends values and save flag", async () => {
  const onDone = vi.fn();
  render(<CredentialDialog event={pw()} title="admin@web01" onDone={onDone} />);
  await userEvent.type(screen.getByLabelText("Password"), "s3cret");
  await userEvent.click(screen.getByRole("switch", { name: "Save password in the vault" }));
  await userEvent.keyboard("{Enter}");
  expect(api.promptAnswer).toHaveBeenCalledWith(3, { kind: "credentials", values: ["s3cret"], save: true });
  expect(onDone).toHaveBeenCalled();
});

test("save checkbox only for password prompts that can be saved", () => {
  const { rerender } = render(<CredentialDialog event={pw({ canSave: false })} title="x" onDone={() => {}} />);
  expect(screen.queryByRole("switch")).not.toBeInTheDocument();
  rerender(<CredentialDialog event={pw({ kind: "passphrase", promptId: 4 })} title="x" onDone={() => {}} />);
  expect(screen.queryByRole("switch")).not.toBeInTheDocument();
});

test("interactive prompts: one field per prompt, echo decides the field type", async () => {
  const ev = pw({
    kind: "interactive",
    name: "2FA",
    instructions: "Enter both",
    prompts: [
      { text: "Password: ", echo: false },
      { text: "Code: ", echo: true },
    ],
    canSave: false,
  });
  render(<CredentialDialog event={ev} title="x" onDone={() => {}} />);
  expect(screen.getByText("Enter both")).toBeInTheDocument();
  const p = screen.getByLabelText("Password:");
  const c = screen.getByLabelText("Code:");
  expect(p).toHaveAttribute("type", "password");
  expect(c).toHaveAttribute("type", "text");
  await userEvent.type(p, "pw");
  await userEvent.type(c, "123456{Enter}");
  expect(api.promptAnswer).toHaveBeenCalledWith(3, { kind: "credentials", values: ["pw", "123456"], save: false });
});

test("attempt counter from the second attempt", () => {
  render(<CredentialDialog event={pw({ attempt: 2 })} title="x" onDone={() => {}} />);
  expect(screen.getByText("Attempt 2 of 3")).toBeInTheDocument();
});

test("escape cancels", async () => {
  render(<CredentialDialog event={pw()} title="x" onDone={() => {}} />);
  await userEvent.keyboard("{Escape}");
  expect(api.promptAnswer).toHaveBeenCalledWith(3, { kind: "cancelled" });
});

test("save_label_names_the_shared_entry", () => {
  render(<CredentialDialog event={pw()} title="x" sharedEntry={{ name: "Domain-Admin", count: 3 }} onDone={() => {}} />);
  expect(screen.getByText(/Save in “Domain-Admin” – applies to all 3 sessions/)).toBeInTheDocument();
});

test("the name of the shared entry has no hidden characters and no wide gap", () => {
  render(<CredentialDialog event={pw()} title="x" sharedEntry={{ name: "Entry\u202E\u3000\u3000x", count: 3 }} onDone={() => {}} />);
  expect(screen.getByRole("dialog").textContent).toContain("Save in “Entry x” – applies to all 3 sessions");
});

test("password dialog with a user field: pre-filled, editable, both values sent", async () => {
  const ev = pw({
    prompts: [
      { text: "", echo: true },
      { text: "", echo: false },
    ],
    defaults: ["rene", ""],
  });
  render(<CredentialDialog event={ev} title="mac" onDone={() => {}} />);
  const user = screen.getByLabelText("User name");
  expect(user).toHaveValue("rene");
  expect(user).toHaveAttribute("type", "text");
  await userEvent.clear(user);
  await userEvent.type(user, "anna");
  await userEvent.type(screen.getByLabelText("Password"), "pw{Enter}");
  expect(api.promptAnswer).toHaveBeenCalledWith(3, { kind: "credentials", values: ["anna", "pw"], save: false });
});

test("the server's texts are marked as such and never become the heading", () => {
  const ev = pw({
    kind: "interactive",
    name: "\u202eUnlock\u200b vault",
    instructions: "Line one\r\nline\u0007 two " + "i".repeat(5000),
    prompts: [{ text: "Master\u202e password: " + "p".repeat(5000), echo: false }],
    canSave: false,
  });
  render(<CredentialDialog event={ev} title="admin@web01" onDone={() => {}} />);
  expect(screen.getByRole("dialog")).toHaveAccessibleName("Login – admin@web01");
  expect(screen.getByText(/The texts below come from the server, not from RAK\./)).toBeInTheDocument();
  expect(screen.getByText("Unlock vault")).toBeInTheDocument();
  expect(screen.getByText(/^Line one line two i+…$/).textContent).toHaveLength(1000);
  expect(screen.getByText(/^Master password: p+…$/).textContent).toHaveLength(500);
});

test("RAK's own password question carries no server note", () => {
  render(<CredentialDialog event={pw()} title="x" onDone={() => {}} />);
  expect(screen.queryByText(/come from the server/)).not.toBeInTheDocument();
});
