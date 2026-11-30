import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import ConflictDialog from "./ConflictDialog";
import { api, ApiError } from "../api";
import { useVault } from "../stores/vault";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      vaultSave: vi.fn(async () => {}),
      vaultReload: vi.fn(async () => {}),
      vaultPickNew: vi.fn(async () => "D:/x/copy.rmvault"),
      vaultSaveAsCopy: vi.fn(async () => {}),
      vaultStatus: vi.fn(async () => ({ unlocked: true, path: "p", name: "n" })),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
    },
  };
});


beforeEach(() => {
  vi.clearAllMocks();
  useVault.setState({ saveProblem: null });
});

test("missing file: explains it, retry saves and closes", async () => {
  useVault.setState({ saveProblem: "missing" });
  const user = userEvent.setup();
  render(<ConflictDialog />);
  expect(screen.getByText(/could not be found/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Reload/ })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Try again" }));
  expect(api.vaultSave).toHaveBeenCalled();
  expect(useVault.getState().saveProblem).toBeNull();
});

test("conflict: offers reload and can be closed", async () => {
  useVault.setState({ saveProblem: "conflict" });
  const user = userEvent.setup();
  render(<ConflictDialog />);
  expect(screen.getByText(/changed by another program/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Reload/ })).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Close" }));
  expect(useVault.getState().saveProblem).toBeNull();
});

test("busy: names who is saving and tries again", async () => {
  useVault.setState({ saveProblem: "busy", problemWho: "b@pc2" });
  const user = userEvent.setup();
  render(<ConflictDialog />);
  expect(screen.getByText(/The vault is being saved by b@pc2 right now/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /copy/ })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Try again" }));
  expect(api.vaultSave).toHaveBeenCalled();
  expect(useVault.getState().saveProblem).toBeNull();
});

test("busy again after a retry keeps the dialog open", async () => {
  vi.mocked(api.vaultSave).mockRejectedValueOnce(new ApiError("vault.busy", "c@pc3"));
  useVault.setState({ saveProblem: "busy", problemWho: "b@pc2" });
  const user = userEvent.setup();
  render(<ConflictDialog />);
  await user.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText(/being saved by c@pc3/)).toBeInTheDocument();
  expect(useVault.getState().saveProblem).toBe("busy");
});

test("save as copy asks the core for a place with the purpose copy", async () => {
  useVault.setState({ saveProblem: "conflict" });
  const user = userEvent.setup();
  render(<ConflictDialog />);
  await user.click(screen.getByRole("button", { name: /Save my version as a copy/ }));
  expect(api.vaultPickNew).toHaveBeenCalledWith("copy", "connections-copy.rmvault");
  expect(api.vaultSaveAsCopy).toHaveBeenCalledWith("D:/x/copy.rmvault");
});
