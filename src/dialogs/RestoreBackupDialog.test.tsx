import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import RestoreBackupDialog from "./RestoreBackupDialog";
import { api, ApiError } from "../api";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      vaultRestorePick: vi.fn(),
      vaultRestoreConfirm: vi.fn(),
      vaultRestoreCancel: vi.fn(async () => {}),
      vaultStatus: vi.fn(async () => ({ unlocked: true, path: "p", name: "n", recovery: null })),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
    },
  };
});

beforeEach(() => vi.resetAllMocks());

test("restore_from_backup_menu_asks_for_the_backup_password", async () => {
  const user = userEvent.setup();
  const onClose = vi.fn();
  vi.mocked(api.vaultRestorePick).mockResolvedValue({ revision: 12, savedAtMs: 1_767_225_600_000, by: "anna@pc1", sessions: 3 });
  vi.mocked(api.vaultRestoreConfirm).mockResolvedValue(true);
  vi.mocked(api.vaultRestoreCancel).mockResolvedValue();
  render(<RestoreBackupDialog onClose={onClose} />);
  const choose = screen.getByRole("button", { name: "Choose backup file…" });
  expect(choose).toBeDisabled();
  await user.type(screen.getByLabelText("Master password of the backup"), "alt-pw");
  await user.click(choose);
  expect(api.vaultRestorePick).toHaveBeenCalledWith("alt-pw");
  // the backup is shown before anything is replaced
  expect(await screen.findByText("Revision: 12")).toBeInTheDocument();
  expect(screen.getByText("By: anna@pc1")).toBeInTheDocument();
  // the local time and, behind it, the same UTC time the native question shows
  expect(screen.getByText(/^Saved: .* \(2026-01-01 00:00 UTC\)$/)).toBeInTheDocument();
  expect(screen.getByText("Sessions: 3")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Restore" }));
  expect(api.vaultRestoreConfirm).toHaveBeenCalledWith(12);
  expect(onClose).toHaveBeenCalled();
});

test("cancelling_the_native_file_dialog_stays_on_the_password_step", async () => {
  const user = userEvent.setup();
  vi.mocked(api.vaultRestorePick).mockResolvedValue(null);
  render(<RestoreBackupDialog onClose={vi.fn()} />);
  await user.type(screen.getByLabelText("Master password of the backup"), "pw");
  await user.click(screen.getByRole("button", { name: "Choose backup file…" }));
  expect(await screen.findByRole("button", { name: "Choose backup file…" })).toBeInTheDocument();
  expect(screen.queryByText(/Revision:/)).not.toBeInTheDocument();
});

test("a_foreign_backup_is_named", async () => {
  const user = userEvent.setup();
  vi.mocked(api.vaultRestorePick).mockRejectedValue(new ApiError("vault.backup_foreign"));
  render(<RestoreBackupDialog onClose={vi.fn()} />);
  await user.type(screen.getByLabelText("Master password of the backup"), "pw");
  await user.click(screen.getByRole("button", { name: "Choose backup file…" }));
  expect(await screen.findByText(/belongs to a different vault/)).toBeInTheDocument();
});

test("dismissing_after_a_pick_drops_it_in_the_core", async () => {
  const user = userEvent.setup();
  const onClose = vi.fn();
  vi.mocked(api.vaultRestorePick).mockResolvedValue({ revision: 5, savedAtMs: null, by: null, sessions: 0 });
  vi.mocked(api.vaultRestoreCancel).mockResolvedValue();
  render(<RestoreBackupDialog onClose={onClose} />);
  await user.type(screen.getByLabelText("Master password of the backup"), "pw");
  await user.click(screen.getByRole("button", { name: "Choose backup file…" }));
  await screen.findByText("Revision: 5");
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(api.vaultRestoreCancel).toHaveBeenCalledTimes(1);
  expect(api.vaultRestoreConfirm).not.toHaveBeenCalled();
  expect(onClose).toHaveBeenCalled();
});

test("a_declined_native_confirmation_keeps_the_pick", async () => {
  const user = userEvent.setup();
  const onClose = vi.fn();
  vi.mocked(api.vaultRestorePick).mockResolvedValue({ revision: 5, savedAtMs: null, by: null, sessions: 0 });
  vi.mocked(api.vaultRestoreConfirm).mockResolvedValue(false);
  render(<RestoreBackupDialog onClose={onClose} />);
  await user.type(screen.getByLabelText("Master password of the backup"), "pw");
  await user.click(screen.getByRole("button", { name: "Choose backup file…" }));
  await screen.findByText("Revision: 5");
  await user.click(screen.getByRole("button", { name: "Restore" }));
  expect(onClose).not.toHaveBeenCalled();
  expect(screen.getByText("Revision: 5")).toBeInTheDocument();
});

async function pickedDialog() {
  const user = userEvent.setup();
  vi.mocked(api.vaultRestorePick).mockResolvedValue({ revision: 5, savedAtMs: null, by: null, sessions: 0 });
  vi.mocked(api.vaultRestoreCancel).mockResolvedValue();
  const onClose = vi.fn();
  const view = render(<RestoreBackupDialog onClose={onClose} />);
  await user.type(screen.getByLabelText("Master password of the backup"), "pw");
  await user.click(screen.getByRole("button", { name: "Choose backup file…" }));
  await screen.findByText("Revision: 5");
  return { user, onClose, view };
}

test("unmount_after_pick_cancels_the_pick", async () => {
  const { view } = await pickedDialog();
  view.unmount();
  expect(api.vaultRestoreCancel).toHaveBeenCalledTimes(1);
});

test("unmount_after_a_confirmed_restore_does_not_cancel", async () => {
  const { user, view } = await pickedDialog();
  vi.mocked(api.vaultRestoreConfirm).mockResolvedValue(true);
  await user.click(screen.getByRole("button", { name: "Restore" }));
  view.unmount();
  expect(api.vaultRestoreCancel).not.toHaveBeenCalled();
});

test("cancel_is_disabled_while_confirming", async () => {
  const { user, onClose } = await pickedDialog();
  let done: (v: boolean) => void = () => {};
  vi.mocked(api.vaultRestoreConfirm).mockReturnValue(new Promise<boolean>((r) => (done = r)));
  await user.click(screen.getByRole("button", { name: "Restore" }));
  expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled();
  await user.keyboard("{Escape}");
  expect(onClose).not.toHaveBeenCalled();
  expect(api.vaultRestoreCancel).not.toHaveBeenCalled();
  await act(async () => done(false));
  expect(screen.getByRole("button", { name: "Cancel" })).toBeEnabled();
});

test("the_backup_writer_is_shown_without_hidden_characters", async () => {
  const user = userEvent.setup();
  vi.mocked(api.vaultRestorePick).mockResolvedValue({
    revision: 5,
    savedAtMs: null,
    by: "anna\u2028\u202E@pc1" + "x".repeat(100),
    sessions: 1,
  });
  vi.mocked(api.vaultRestoreCancel).mockResolvedValue();
  render(<RestoreBackupDialog onClose={vi.fn()} />);
  await user.type(screen.getByLabelText("Master password of the backup"), "pw");
  await user.click(screen.getByRole("button", { name: "Choose backup file…" }));
  const by = await screen.findByText(/^By: anna@pc1/);
  expect(by.textContent).not.toMatch(/[\u2028\u202E]/);
  expect(by.textContent).toContain("…");
});
