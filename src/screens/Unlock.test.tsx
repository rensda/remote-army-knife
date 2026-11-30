import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import Unlock from "./Unlock";
import LockHolderNotice from "../components/LockHolderNotice";
import { api, ApiError } from "../api";
import { useVault } from "../stores/vault";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, vaultOpen: vi.fn(), vaultRecoveryDismiss: vi.fn(async () => {}) } };
});
vi.mock("@tauri-apps/plugin-dialog", () => ({ open: vi.fn(async () => null), save: vi.fn() }));

function setup() {
  const onUnlocked = vi.fn();
  render(
    <Unlock
      vaultPath={"C:\\v\\firma.rmvault"}
      recent={["C:\\v\\firma.rmvault", "D:\\stick\\home.rmvault"]}
      onUnlocked={onUnlocked}
      onSelectVault={() => {}}
      onCreateNew={() => {}}
    />,
  );
  return { onUnlocked, user: userEvent.setup() };
}

test("shows the vault name", () => {
  setup();
  expect(screen.getByText("firma")).toBeInTheDocument();
});

test("wrong password shows translated error and clears field", async () => {
  vi.mocked(api.vaultOpen).mockRejectedValueOnce(new ApiError("vault.wrong_password"));
  const { onUnlocked, user } = setup();
  const field = screen.getByLabelText("Master password");
  await user.type(field, "nope{Enter}");
  expect(await screen.findByText(/Wrong master password/)).toBeInTheDocument();
  expect(field).toHaveValue("");
  expect(onUnlocked).not.toHaveBeenCalled();
});

test("enter unlocks and passes the result on", async () => {
  const result = {
    status: { unlocked: true, path: "C:\\v\\firma.rmvault", name: "firma", recovery: null },
    lockHolder: null,
  };
  vi.mocked(api.vaultOpen).mockResolvedValueOnce(result);
  const { onUnlocked, user } = setup();
  await user.type(screen.getByLabelText("Master password"), "secret{Enter}");
  expect(api.vaultOpen).toHaveBeenCalledWith("C:\\v\\firma.rmvault", "secret");
  expect(onUnlocked).toHaveBeenCalledWith(result);
});

test("lock holder hint is shown", () => {
  render(<LockHolderNotice holder={{ host: "OFFICE-PC", pid: 4242 }} onDismiss={() => {}} />);
  expect(screen.getByText(/OFFICE-PC/)).toHaveTextContent("process 4242");
});

test("shows_where_unsaved_changes_were_kept", () => {
  render(
    <Unlock
      vaultPath={"C:\\v\\firma.rmvault"}
      recent={[]}
      recovery={"C:\\data\\recovery\\firma-1.rmvault"}
      onUnlocked={() => {}}
      onSelectVault={() => {}}
      onCreateNew={() => {}}
    />,
  );
  const notice = screen.getByText(/could not be saved/);
  expect(notice).toHaveTextContent("C:\\data\\recovery\\firma-1.rmvault");
});

test("recovery_notice_can_be_dismissed", async () => {
  const user = userEvent.setup();
  useVault.setState({ status: { unlocked: false, path: null, name: null, recovery: "C:\\r\\v-1.rmvault" } });
  render(
    <Unlock
      vaultPath={"C:\\v\\firma.rmvault"}
      recent={[]}
      recovery={"C:\\r\\v-1.rmvault"}
      onUnlocked={() => {}}
      onSelectVault={() => {}}
      onCreateNew={() => {}}
    />,
  );
  await user.click(screen.getByRole("button", { name: "Dismiss" }));
  expect(api.vaultRecoveryDismiss).toHaveBeenCalled();
  expect(useVault.getState().status.recovery).toBeNull();
});

test("weak_password_after_unlock_sets_the_flag", async () => {
  const result = { status: { unlocked: true, path: "C:\v\firma.rmvault", name: "firma", recovery: null }, lockHolder: null };
  vi.mocked(api.vaultOpen).mockResolvedValue(result);
  useVault.setState({ weakPassword: false });
  const { user } = setup();
  await user.type(screen.getByLabelText("Master password"), "secret{Enter}");
  await vi.waitFor(() => expect(useVault.getState().weakPassword).toBe(true));
  useVault.setState({ weakPassword: false });
  await user.type(screen.getByLabelText("Master password"), "correct horse battery staple 42!{Enter}");
  await vi.waitFor(() => expect(api.vaultOpen).toHaveBeenCalledTimes(2));
  expect(useVault.getState().weakPassword).toBe(false);
});

test("a_failed_unlock_sets_no_weak_flag", async () => {
  vi.mocked(api.vaultOpen).mockRejectedValueOnce(new ApiError("vault.wrong_password"));
  useVault.setState({ weakPassword: false });
  const { user } = setup();
  await user.type(screen.getByLabelText("Master password"), "nope{Enter}");
  await screen.findByText(/Wrong master password/);
  expect(useVault.getState().weakPassword).toBe(false);
});
