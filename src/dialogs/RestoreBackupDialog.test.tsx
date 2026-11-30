import { render, screen } from "@testing-library/react";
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
