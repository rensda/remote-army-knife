import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import MergeConflictDialog from "./MergeConflictDialog";
import { api, ApiError } from "../api";
import { useVault } from "../stores/vault";
import type { MergeConflict } from "../types";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      vaultConflicts: vi.fn(),
      vaultResolve: vi.fn(async () => {}),
      vaultStatus: vi.fn(async () => ({ unlocked: true, path: "p", name: "n", recovery: null })),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
    },
  };
});

const conflicts: MergeConflict[] = [
  { kind: "Session", key: "s1", name: "web01", mine: "Modified", theirs: "Modified", theirsBy: "b@pc2" },
  { kind: "Credential", key: "c1", name: "Domain-Admin", mine: "Modified", theirs: "Deleted", theirsBy: "b@pc2" },
];

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(api.vaultConflicts).mockResolvedValue(conflicts);
  useVault.setState({ saveProblem: "merge", problemWho: null });
});

test("lists_conflicts_and_sends_the_picks", async () => {
  const user = userEvent.setup();
  render(<MergeConflictDialog />);
  expect(await screen.findByText("web01")).toBeInTheDocument();
  expect(screen.getByText("Domain-Admin")).toBeInTheDocument();
  expect(screen.getByText(/Deleted elsewhere, changed by you/)).toBeInTheDocument();
  expect(screen.getAllByRole("radio", { name: "My version" })).toHaveLength(2);
  expect(screen.getAllByRole("radio", { name: "Version by b@pc2" })).toHaveLength(2);
  await user.click(screen.getByRole("button", { name: "All mine" }));
  expect(api.vaultResolve).toHaveBeenCalledWith([
    { kind: "Session", key: "s1", side: "Mine" },
    { kind: "Credential", key: "c1", side: "Mine" },
  ]);
  expect(useVault.getState().saveProblem).toBeNull();
});

test("one_choice_per_record_is_sent", async () => {
  const user = userEvent.setup();
  render(<MergeConflictDialog />);
  await screen.findByText("web01");
  const save = screen.getByRole("button", { name: "Save choice" });
  expect(save).toBeDisabled();
  await user.click(screen.getAllByRole("radio", { name: "My version" })[0]);
  await user.click(screen.getAllByRole("radio", { name: "Version by b@pc2" })[1]);
  await user.click(save);
  expect(api.vaultResolve).toHaveBeenCalledWith([
    { kind: "Session", key: "s1", side: "Mine" },
    { kind: "Credential", key: "c1", side: "Theirs" },
  ]);
});

test("a_new_conflict_while_resolving_lists_again", async () => {
  const user = userEvent.setup();
  vi.mocked(api.vaultResolve).mockRejectedValueOnce(new ApiError("vault.merge_conflict"));
  render(<MergeConflictDialog />);
  await screen.findByText("web01");
  vi.mocked(api.vaultConflicts).mockResolvedValue([conflicts[0]]);
  await user.click(screen.getByRole("button", { name: "All by b@pc2" }));
  expect(api.vaultResolve).toHaveBeenCalledWith([
    { kind: "Session", key: "s1", side: "Theirs" },
    { kind: "Credential", key: "c1", side: "Theirs" },
  ]);
  await waitFor(() => expect(screen.queryByText("Domain-Admin")).not.toBeInTheDocument());
  expect(screen.getByText(/saved again meanwhile/)).toBeInTheDocument();
  expect(useVault.getState().saveProblem).toBe("merge");
});
