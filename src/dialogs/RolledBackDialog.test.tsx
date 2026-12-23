import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import RolledBackDialog, { RolledBackOpenDialog } from "./RolledBackDialog";
import ConflictDialog from "../components/ConflictDialog";
import StatusBar from "../layout/StatusBar";
import { api } from "../api";
import { useVault } from "../stores/vault";

vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}), emit: vi.fn(async () => {}) }));
vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      vaultWriteBack: vi.fn(async () => {}),
      vaultStatus: vi.fn(async () => ({ unlocked: true, path: "p", name: "n", recovery: null, unsaved: true })),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
      vaultProblemCleared: vi.fn(async () => {}),
      autolockRemaining: vi.fn(async () => null),
    },
  };
});

beforeEach(() => {
  vi.clearAllMocks();
  useVault.setState({
    status: { unlocked: true, path: "p", name: "n", recovery: null, unsaved: true },
    saveProblem: "rolledBack",
    problemWho: null,
    rollback: { file: 4, mark: 7 },
  });
});

test("rolled_back_while_open_offers_write_back_and_later", async () => {
  const user = userEvent.setup();
  render(<ConflictDialog />);
  expect(screen.getByText(/revision 4 instead of 7/)).toBeInTheDocument();
  // later: the dialog closes, the status line carries the hint
  await user.click(screen.getByRole("button", { name: "Decide later" }));
  expect(useVault.getState().saveProblem).toBeNull();
  expect(api.vaultWriteBack).not.toHaveBeenCalled();
  expect(useVault.getState().rollback).toEqual({ file: 4, mark: 7 });
  render(<StatusBar />);
  expect(await screen.findByText(/saving is blocked/)).toBeInTheDocument();
  // the status line writes back too
  await user.click(screen.getByRole("button", { name: "Write my state back" }));
  expect(api.vaultWriteBack).toHaveBeenCalledTimes(1);
});

test("write_back_calls_the_core_and_closes", async () => {
  const user = userEvent.setup();
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: true, path: "p", name: "n", recovery: null, unsaved: false });
  render(<RolledBackDialog />);
  await user.click(screen.getByRole("button", { name: "Write my state back" }));
  expect(api.vaultWriteBack).toHaveBeenCalledTimes(1);
  expect(useVault.getState().saveProblem).toBeNull();
  expect(useVault.getState().rollback).toBeNull();
});

test("rolled_back_on_open_same_key_needs_a_second_confirmation", async () => {
  const user = userEvent.setup();
  const onAccept = vi.fn(async () => {});
  const onCancel = vi.fn();
  render(<RolledBackOpenDialog info={{ file: 4, mark: 7, otherKey: false }} onAccept={onAccept} onCancel={onCancel} />);
  expect(screen.getByText(/revision 4 instead of 7/)).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Open anyway and adopt this state" }));
  // the core asks natively; the dialog only hands the decision on
  expect(onAccept).toHaveBeenCalledTimes(1);
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(onCancel).toHaveBeenCalledTimes(1);
});

test("rolled_back_on_open_other_key_cannot_be_opened", async () => {
  const user = userEvent.setup();
  const onForget = vi.fn(async () => {});
  render(<RolledBackOpenDialog info={{ file: 4, mark: 7, otherKey: true }} onAccept={vi.fn()} onCancel={vi.fn()} onForget={onForget} />);
  expect(screen.getByText(/uses an earlier master password/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /adopt this state/ })).not.toBeInTheDocument();
  // the legitimate way out, with its warning
  expect(screen.getByText(/Forget the stored state only if the file was replaced legitimately/)).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Forget the stored state of this file" }));
  expect(onForget).toHaveBeenCalledTimes(1);
});

// The background check of the file opens this dialog: the user can be typing in a terminal.
test("an_enter_meant_for_something_else_writes_nothing_back", async () => {
  render(<RolledBackDialog />);
  expect(screen.getByRole("button", { name: "Decide later" })).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  expect(api.vaultWriteBack).not.toHaveBeenCalled();
});
