import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import PasswordChangedDialog from "./PasswordChangedDialog";
import { api, ApiError } from "../api";
import { useVault } from "../stores/vault";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      vaultReopen: vi.fn(async () => {}),
      vaultStatus: vi.fn(async () => ({ unlocked: true, path: "p", name: "n", recovery: null })),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
    },
  };
});

beforeEach(() => vi.clearAllMocks());

test("new_password_reopens", async () => {
  const user = userEvent.setup();
  useVault.setState({ saveProblem: "password" });
  vi.mocked(api.vaultReopen).mockRejectedValueOnce(new ApiError("vault.wrong_password"));
  render(<PasswordChangedDialog />);
  expect(screen.getByText(/master password of this vault was changed/)).toBeInTheDocument();
  const go = screen.getByRole("button", { name: "Continue" });
  expect(go).toBeDisabled();
  const field = screen.getByLabelText("New master password");
  await user.type(field, "alt");
  await user.click(go);
  expect(await screen.findByText(/Wrong master password/)).toBeInTheDocument();
  expect(useVault.getState().saveProblem).toBe("password");
  await user.clear(field);
  await user.type(field, "neu");
  await user.click(go);
  expect(api.vaultReopen).toHaveBeenLastCalledWith("neu");
  expect(useVault.getState().saveProblem).toBeNull();
});
