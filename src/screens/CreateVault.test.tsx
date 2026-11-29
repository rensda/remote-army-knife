import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import CreateVault from "./CreateVault";
import { api } from "../api";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, vaultCreate: vi.fn() } };
});
vi.mock("@tauri-apps/plugin-dialog", () => ({ save: vi.fn(async () => "C:\\x\\new.rmvault") }));

const STRONG = "correct horse battery staple 42!";

function setup() {
  const onCreated = vi.fn();
  render(<CreateVault initialPath={"C:\\v\\main.rmvault"} onCreated={onCreated} onCancel={() => {}} />);
  const button = screen.getByRole("button", { name: "Create vault" });
  return { onCreated, button, user: userEvent.setup() };
}

test("create button enabled only with matching passwords and acknowledgement", async () => {
  const { button, user } = setup();
  expect(button).toBeDisabled();
  await user.type(screen.getByLabelText("Master password"), STRONG);
  await user.type(screen.getByLabelText("Repeat master password"), STRONG + "x");
  await user.click(screen.getByRole("checkbox"));
  expect(button).toBeDisabled();
  expect(screen.getByText("The passwords do not match.")).toBeInTheDocument();
  await user.type(screen.getByLabelText("Repeat master password"), "{Backspace}");
  expect(button).toBeEnabled();
  await user.click(screen.getByRole("checkbox"));
  expect(button).toBeDisabled();
});

test("weak password shows warning but does not block", async () => {
  const { button, user } = setup();
  await user.type(screen.getByLabelText("Master password"), "abc");
  await user.type(screen.getByLabelText("Repeat master password"), "abc");
  await user.click(screen.getByRole("checkbox"));
  expect(screen.getByText(/This password is weak/)).toBeInTheDocument();
  expect(button).toBeEnabled();
});

test("strong password shows no weakness warning", async () => {
  const { user } = setup();
  await user.type(screen.getByLabelText("Master password"), STRONG);
  expect(screen.queryByText(/This password is weak/)).not.toBeInTheDocument();
});

test("submits path and password and reports the result", async () => {
  const status = { unlocked: true, path: "C:\\v\\main.rmvault", name: "main", recovery: null };
  vi.mocked(api.vaultCreate).mockResolvedValueOnce(status);
  const { button, onCreated, user } = setup();
  await user.type(screen.getByLabelText("Master password"), STRONG);
  await user.type(screen.getByLabelText("Repeat master password"), STRONG);
  await user.click(screen.getByRole("checkbox"));
  await user.click(button);
  expect(api.vaultCreate).toHaveBeenCalledWith("C:\\v\\main.rmvault", STRONG);
  expect(onCreated).toHaveBeenCalledWith(status);
});

test("choose asks for a file location", async () => {
  const { user } = setup();
  await user.click(screen.getByRole("button", { name: "Choose…" }));
  expect(screen.getByDisplayValue("C:\\x\\new.rmvault")).toBeInTheDocument();
});
