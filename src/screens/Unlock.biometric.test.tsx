import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import Unlock from "./Unlock";
import { api, ApiError } from "../api";
import { useVault } from "../stores/vault";
import type { BiometricStatus } from "../types";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      vaultOpen: vi.fn(),
      vaultForgetMark: vi.fn(),
      biometricStatus: vi.fn(),
      biometricUnlock: vi.fn(),
      updateCheck: vi.fn(),
    },
  };
});

const PATH = "C:\\v\\firma.rmvault";
const result = { status: { unlocked: true, path: PATH, name: "firma", recovery: null }, lockHolder: null };
const hello: BiometricStatus = { method: "windowsHello", availability: "available", enrolled: true };

function setup(status: BiometricStatus) {
  vi.mocked(api.biometricStatus).mockResolvedValue(status);
  const onUnlocked = vi.fn();
  render(<Unlock vaultPath={PATH} recent={[PATH]} onUnlocked={onUnlocked} onSelectVault={() => {}} onCreateNew={() => {}} />);
  return { onUnlocked, user: userEvent.setup() };
}

beforeEach(() => vi.clearAllMocks());

test("enrolled vault offers the button and keeps the password field", async () => {
  vi.mocked(api.biometricUnlock).mockResolvedValueOnce(result);
  useVault.setState({ weakPassword: true });
  const { onUnlocked, user } = setup(hello);
  await user.click(await screen.findByRole("button", { name: "Unlock with Windows Hello" }));
  expect(api.biometricStatus).toHaveBeenCalledWith(PATH);
  expect(api.biometricUnlock).toHaveBeenCalledWith(PATH, "en");
  expect(onUnlocked).toHaveBeenCalledWith(result);
  expect(useVault.getState().weakPassword).toBe(false);
  expect(screen.getByLabelText("Master password")).toBeInTheDocument();
});

test("touch id is named as such", async () => {
  setup({ method: "touchId", availability: "available", enrolled: true });
  expect(await screen.findByRole("button", { name: "Unlock with Touch ID" })).toBeInTheDocument();
});

test("no button when not enrolled, not available or not supported", async () => {
  for (const s of [
    { ...hello, enrolled: false },
    { ...hello, availability: "notSetUp" as const },
    { method: null, availability: "unsupported" as const, enrolled: false },
  ]) {
    setup(s);
    await vi.waitFor(() => expect(api.biometricStatus).toHaveBeenCalled());
    expect(screen.queryByRole("button", { name: /Windows Hello/ })).toBeNull();
    cleanup();
    vi.mocked(api.biometricStatus).mockClear();
  }
});

test("a changed master password removes the button and says why", async () => {
  vi.mocked(api.biometricUnlock).mockRejectedValueOnce(new ApiError("biometric.stale"));
  const { onUnlocked, user } = setup(hello);
  await user.click(await screen.findByRole("button", { name: "Unlock with Windows Hello" }));
  expect(
    await screen.findByText(/master password of this vault has changed, so Windows Hello unlock was turned off/),
  ).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Unlock with Windows Hello" })).toBeNull();
  expect(onUnlocked).not.toHaveBeenCalled();
});

test("a cancelled prompt keeps the button", async () => {
  vi.mocked(api.biometricUnlock).mockRejectedValueOnce(new ApiError("biometric.canceled"));
  const { user } = setup(hello);
  await user.click(await screen.findByRole("button", { name: "Unlock with Windows Hello" }));
  expect(await screen.findByText(/Windows Hello was not confirmed/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Unlock with Windows Hello" })).toBeInTheDocument();
});

test("a rolled back file asks for the password instead of opening the dialog", async () => {
  vi.mocked(api.biometricUnlock).mockRejectedValueOnce(
    Object.assign(new ApiError("vault.rolled_back"), { file: 4, mark: 7, otherKey: false }),
  );
  const { user } = setup(hello);
  await user.click(await screen.findByRole("button", { name: "Unlock with Windows Hello" }));
  expect(await screen.findByText(/Unlock with the master password to decide/)).toBeInTheDocument();
  expect(screen.queryByText(/revision 4 instead of 7/)).toBeNull();
});

test("forgetting the stored state removes the button", async () => {
  vi.mocked(api.vaultOpen)
    .mockRejectedValueOnce(Object.assign(new ApiError("vault.rolled_back"), { file: 4, mark: 7, otherKey: true }))
    .mockRejectedValueOnce(new ApiError("vault.wrong_password"));
  vi.mocked(api.vaultForgetMark).mockResolvedValueOnce(true);
  const { user } = setup(hello);
  await screen.findByRole("button", { name: "Unlock with Windows Hello" });
  await user.type(screen.getByLabelText("Master password"), "secret{Enter}");
  await user.click(await screen.findByRole("button", { name: "Forget the stored state of this file" }));
  expect(await screen.findByText(/Wrong master password/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Unlock with Windows Hello" })).toBeNull();
});
