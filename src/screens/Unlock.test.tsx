import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import Unlock from "./Unlock";
import LockHolderNotice from "../components/LockHolderNotice";
import { api, ApiError } from "../api";
import { useVault } from "../stores/vault";
import { useUpdate } from "../stores/update";
import type { UpdateCheck } from "../types";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      vaultOpen: vi.fn(),
      vaultOpenAcceptOlder: vi.fn(),
      vaultForgetMark: vi.fn(),
      vaultRecoveryDismiss: vi.fn(async () => {}),
      settingsResetAcknowledge: vi.fn(async () => {}),
      vaultPickExisting: vi.fn(async () => null),
      updateCheck: vi.fn(),
    },
  };
});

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
  render(<LockHolderNotice holder={{ host: "OFFICE-PC", pid: 4242, state: "open", at: null }} onDismiss={() => {}} />);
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

test("reset_settings_are_shown_and_unlocking_waits_for_the_acknowledgement", async () => {
  const user = userEvent.setup();
  const reset = { kind: "damaged" as const, copy: "C:\\data\\settings.json.broken-1765900000" };
  useVault.setState({ status: { unlocked: false, path: null, name: null, recovery: null, settingsReset: reset } });
  const result = { status: { unlocked: true, path: "C:\\v\\firma.rmvault", name: "firma", recovery: null }, lockHolder: null };
  vi.mocked(api.vaultOpen).mockResolvedValueOnce(result);
  const onUnlocked = vi.fn();
  const { rerender } = render(
    <Unlock
      vaultPath={"C:\\v\\firma.rmvault"}
      recent={[]}
      settingsReset={reset}
      onUnlocked={onUnlocked}
      onSelectVault={() => {}}
      onCreateNew={() => {}}
    />,
  );
  const notice = screen.getByRole("alert");
  expect(notice).toHaveTextContent(/were damaged and have been reset/);
  expect(notice).toHaveTextContent(/rollback protection and the connection targets confirmed on this PC/);
  expect(notice).toHaveTextContent("C:\\data\\settings.json.broken-1765900000");
  await user.type(screen.getByLabelText("Master password"), "secret{Enter}");
  expect(screen.getByRole("button", { name: "Unlock" })).toBeDisabled();
  expect(api.vaultOpen).not.toHaveBeenCalled();

  await user.click(screen.getByRole("button", { name: "Understood" }));
  expect(api.settingsResetAcknowledge).toHaveBeenCalled();
  expect(useVault.getState().status.settingsReset).toBeNull();
  rerender(
    <Unlock
      vaultPath={"C:\\v\\firma.rmvault"}
      recent={[]}
      settingsReset={useVault.getState().status.settingsReset}
      onUnlocked={onUnlocked}
      onSelectVault={() => {}}
      onCreateNew={() => {}}
    />,
  );
  expect(screen.queryByRole("alert")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Unlock" }));
  expect(api.vaultOpen).toHaveBeenCalledWith("C:\\v\\firma.rmvault", "secret");
  expect(onUnlocked).toHaveBeenCalledWith(result);
});

test("unreadable_settings_say_so_without_a_copy", () => {
  render(
    <Unlock
      vaultPath={"C:\\v\\firma.rmvault"}
      recent={[]}
      settingsReset={{ kind: "unreadable", copy: null }}
      onUnlocked={() => {}}
      onSelectVault={() => {}}
      onCreateNew={() => {}}
    />,
  );
  const notice = screen.getByRole("alert");
  expect(notice).toHaveTextContent(/could not be read/);
  expect(notice).not.toHaveTextContent(/A copy of the file/);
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

const rolledBack = (otherKey: boolean) => Object.assign(new ApiError("vault.rolled_back"), { file: 4, mark: 7, otherKey });

test("rolled_back_on_open_same_key_opens_only_after_the_core_confirmed", async () => {
  const result = { status: { unlocked: true, path: "C:\\v\\firma.rmvault", name: "firma", recovery: null }, lockHolder: null };
  vi.mocked(api.vaultOpen).mockRejectedValueOnce(rolledBack(false));
  vi.mocked(api.vaultOpenAcceptOlder).mockResolvedValueOnce(null).mockResolvedValueOnce(result);
  const { onUnlocked, user } = setup();
  await user.type(screen.getByLabelText("Master password"), "secret{Enter}");
  expect(await screen.findByText(/revision 4 instead of 7/)).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Open anyway and adopt this state" }));
  // the native confirmation was cancelled: nothing opened, the question stays
  expect(api.vaultOpenAcceptOlder).toHaveBeenCalledWith("C:\\v\\firma.rmvault", "secret", 4);
  expect(onUnlocked).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Open anyway and adopt this state" }));
  expect(onUnlocked).toHaveBeenCalledWith(result);
});

test("rolled_back_on_open_other_key_offers_forget_and_retries_the_open", async () => {
  const result = { status: { unlocked: true, path: "C:\\v\\firma.rmvault", name: "firma", recovery: null }, lockHolder: null };
  vi.mocked(api.vaultOpen).mockRejectedValueOnce(rolledBack(true)).mockResolvedValueOnce(result);
  vi.mocked(api.vaultForgetMark).mockResolvedValueOnce(false).mockResolvedValueOnce(true);
  const { onUnlocked, user } = setup();
  await user.type(screen.getByLabelText("Master password"), "secret{Enter}");
  expect(await screen.findByText(/uses an earlier master password/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /adopt this state/ })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Forget the stored state of this file" }));
  expect(api.vaultForgetMark).toHaveBeenCalledWith("C:\\v\\firma.rmvault");
  expect(api.vaultOpen).toHaveBeenCalledTimes(1); // declined natively: no retry
  await user.click(screen.getByRole("button", { name: "Forget the stored state of this file" }));
  await vi.waitFor(() => expect(onUnlocked).toHaveBeenCalledWith(result));
  expect(api.vaultOpen).toHaveBeenCalledTimes(2);
  expect(api.vaultOpen).toHaveBeenLastCalledWith("C:\\v\\firma.rmvault", "secret");
});

test("cancelling_the_rollback_question_forgets_the_typed_password", async () => {
  vi.mocked(api.vaultOpen).mockRejectedValueOnce(rolledBack(false));
  const { user } = setup();
  await user.type(screen.getByLabelText("Master password"), "secret{Enter}");
  await screen.findByText(/revision 4 instead of 7/);
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByText(/revision 4 instead of 7/)).not.toBeInTheDocument();
  expect(screen.getByLabelText("Master password")).toHaveValue("");
});

// ----- Updates from the unlock screen (the vault may be too new to open) -----

const upToDate: UpdateCheck = { status: "upToDate", current: "1.5.0", version: null, released: null, notes: null, action: null };
const found: UpdateCheck = {
  status: "available",
  current: "1.5.0",
  version: "1.5.1",
  released: "2026-12-02",
  notes: "Fix A",
  action: "install",
};

beforeEach(() => {
  useUpdate.setState({ available: null, progress: null });
  vi.mocked(api.updateCheck).mockReset();
  vi.mocked(api.updateCheck).mockResolvedValue(upToDate);
});

test("update_now_button_only_appears_for_the_unsupported_version_error", async () => {
  vi.mocked(api.vaultOpen).mockRejectedValueOnce(new ApiError("vault.wrong_password"));
  const { user } = setup();
  expect(screen.queryByRole("button", { name: "Update now…" })).not.toBeInTheDocument();
  await user.type(screen.getByLabelText("Master password"), "nope{Enter}");
  await screen.findByText(/Wrong master password/);
  expect(screen.queryByRole("button", { name: "Update now…" })).not.toBeInTheDocument();
});

test("update_now_button_opens_the_dialog_with_a_fresh_check", async () => {
  vi.mocked(api.vaultOpen).mockRejectedValueOnce(new ApiError("vault.unsupported_version"));
  const { user } = setup();
  await user.type(screen.getByLabelText("Master password"), "secret{Enter}");
  await user.click(await screen.findByRole("button", { name: "Update now…" }));
  expect(await screen.findByRole("dialog")).toBeInTheDocument();
  expect(api.updateCheck).toHaveBeenCalledWith(true);
});

test("available_version_line_opens_the_dialog_with_that_result", async () => {
  useUpdate.setState({ available: found });
  const { user } = setup();
  expect(screen.getByText("Version 1.5.1 available")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "View" }));
  expect(await screen.findByRole("dialog")).toBeInTheDocument();
  expect(api.updateCheck).not.toHaveBeenCalled();
});

test("no_available_line_without_a_found_update", () => {
  setup();
  expect(screen.queryByText(/available/)).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "View" })).not.toBeInTheDocument();
});

test("check_for_updates_button_is_always_there_and_opens_the_dialog", async () => {
  const { user } = setup();
  await user.click(screen.getByRole("button", { name: "Check for updates…" }));
  expect(await screen.findByRole("dialog")).toBeInTheDocument();
  expect(api.updateCheck).toHaveBeenCalledWith(true);
});
