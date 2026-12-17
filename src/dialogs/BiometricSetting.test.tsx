import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import BiometricSetting from "./BiometricSetting";
import { ChangePasswordDialog } from "./SimpleDialogs";
import { api, ApiError } from "../api";
import type { BiometricStatus } from "../types";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: { ...real.api, biometricStatus: vi.fn(), biometricEnable: vi.fn(async () => {}), biometricDisable: vi.fn(async () => {}) },
  };
});

const off: BiometricStatus = { method: "windowsHello", availability: "available", enrolled: false };

beforeEach(() => vi.clearAllMocks());

test("turning on asks for the master password, then enables", async () => {
  vi.mocked(api.biometricStatus).mockResolvedValue(off);
  const user = userEvent.setup();
  render(<BiometricSetting />);
  const sw = await screen.findByRole("switch", { name: "Unlock with Windows Hello" });
  expect(sw).not.toBeChecked();
  expect(screen.getByText(/opens only through Windows Hello/)).toBeInTheDocument();
  await user.click(sw);
  expect(api.biometricEnable).not.toHaveBeenCalled();
  await user.type(screen.getByLabelText("Master password of this vault"), "master{Enter}");
  expect(api.biometricStatus).toHaveBeenCalledWith(null);
  expect(api.biometricEnable).toHaveBeenCalledWith("master", "en");
  expect(sw).toBeChecked();
  expect(screen.queryByLabelText("Master password of this vault")).toBeNull();
});

test("a wrong password is shown and nothing is on", async () => {
  vi.mocked(api.biometricStatus).mockResolvedValue(off);
  vi.mocked(api.biometricEnable).mockRejectedValueOnce(new ApiError("vault.wrong_password"));
  const user = userEvent.setup();
  render(<BiometricSetting />);
  await user.click(await screen.findByRole("switch", { name: "Unlock with Windows Hello" }));
  const field = screen.getByLabelText("Master password of this vault");
  await user.type(field, "nope{Enter}");
  expect(await screen.findByText(/Wrong master password/)).toBeInTheDocument();
  expect(field).toHaveValue("");
});

test("turning off needs no password", async () => {
  vi.mocked(api.biometricStatus).mockResolvedValue({ ...off, enrolled: true });
  const user = userEvent.setup();
  render(<BiometricSetting />);
  const sw = await screen.findByRole("switch", { name: "Unlock with Windows Hello" });
  expect(sw).toBeChecked();
  await user.click(sw);
  expect(api.biometricDisable).toHaveBeenCalled();
  expect(sw).not.toBeChecked();
});

test("touch id is labelled honestly", async () => {
  vi.mocked(api.biometricStatus).mockResolvedValue({ method: "touchId", availability: "available", enrolled: false });
  render(<BiometricSetting />);
  expect(await screen.findByRole("switch", { name: "Unlock with Touch ID" })).toBeInTheDocument();
  expect(screen.getByText(/not bound to Touch ID as long as RAK is not signed with a Developer ID/)).toBeInTheDocument();
});

test("not set up: disabled with a hint; unsupported: hidden", async () => {
  vi.mocked(api.biometricStatus).mockResolvedValueOnce({ ...off, availability: "notSetUp" });
  const { unmount } = render(<BiometricSetting />);
  expect(await screen.findByRole("switch", { name: "Unlock with Windows Hello" })).toBeDisabled();
  expect(screen.getByText(/Set up Windows Hello \(a PIN\)/)).toBeInTheDocument();
  unmount();
  vi.mocked(api.biometricStatus).mockResolvedValueOnce({ method: null, availability: "unsupported", enrolled: false });
  render(<BiometricSetting />);
  await vi.waitFor(() => expect(api.biometricStatus).toHaveBeenCalledTimes(2));
  expect(screen.queryByRole("switch")).toBeNull();
});

test("the password change dialog says it turns biometric unlock off", async () => {
  vi.mocked(api.biometricStatus).mockResolvedValue({ ...off, enrolled: true });
  render(<ChangePasswordDialog onClose={() => {}} onDone={() => {}} />);
  expect(await screen.findByText(/Windows Hello unlock is turned off for this vault when the password changes/)).toBeInTheDocument();
});
