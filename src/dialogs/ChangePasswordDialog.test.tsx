import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import { ChangePasswordDialog } from "./SimpleDialogs";
import { api, ApiError } from "../api";
import { useVault } from "../stores/vault";

vi.mock("@tauri-apps/plugin-opener", () => ({ openUrl: vi.fn(async () => {}) }));
vi.mock("@tauri-apps/api/app", () => ({ getVersion: vi.fn(async () => "1.2.0") }));
vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      vaultChangePassword: vi.fn(async () => {}),
      vaultSave: vi.fn(async () => {}),
      vaultStatus: vi.fn(async () => ({ unlocked: true, path: "p", name: "n", recovery: null })),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
    },
  };
});

beforeEach(() => {
  vi.clearAllMocks();
  useVault.setState({ saveProblem: null, problemWho: null });
});

test("change_password_busy_stays_in_the_form", async () => {
  vi.mocked(api.vaultChangePassword).mockRejectedValueOnce(new ApiError("vault.busy", "b@pc2"));
  const onClose = vi.fn();
  const onDone = vi.fn();
  const user = userEvent.setup();
  render(<ChangePasswordDialog onClose={onClose} onDone={onDone} />);
  await user.type(screen.getByLabelText("Current master password"), "alt");
  await user.type(screen.getByLabelText("New master password"), "neu-sehr-lang-1");
  await user.type(screen.getByLabelText("Repeat new master password"), "neu-sehr-lang-1");
  await user.click(screen.getByRole("button", { name: "OK" }));
  expect(await screen.findByText(/being saved by b@pc2/)).toBeInTheDocument();
  // no save-problem dialog: the password change keeps nothing waiting, and "try again"
  // there would save the vault instead of changing the password
  expect(useVault.getState().saveProblem).toBeNull();
  expect(onClose).not.toHaveBeenCalled();
  expect(onDone).not.toHaveBeenCalled();
  expect(screen.getByLabelText("Current master password")).toHaveValue("alt");
  // the form tries the password change itself again
  await user.click(screen.getByRole("button", { name: "OK" }));
  expect(api.vaultChangePassword).toHaveBeenCalledTimes(2);
  expect(api.vaultSave).not.toHaveBeenCalled();
  expect(onDone).toHaveBeenCalled();
});

test("change_password_button_needs_length_and_strength", async () => {
  const user = userEvent.setup();
  render(<ChangePasswordDialog onClose={() => {}} onDone={() => {}} />);
  const ok = screen.getByRole("button", { name: "OK" });
  const type = async (pw: string) => {
    await user.clear(screen.getByLabelText("New master password"));
    await user.clear(screen.getByLabelText("Repeat new master password"));
    await user.type(screen.getByLabelText("New master password"), pw);
    await user.type(screen.getByLabelText("Repeat new master password"), pw);
  };
  await user.type(screen.getByLabelText("Current master password"), "alt");
  await type("Xk9#vQ2$mLp");
  expect(ok).toBeDisabled();
  await type("passwordpassword");
  expect(ok).toBeDisabled();
  await type("correct horse battery staple 42!");
  expect(ok).toBeEnabled();
});
