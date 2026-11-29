import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import TeamUpgradeDialog from "./TeamUpgradeDialog";
import { api } from "../api";
import { useVault } from "../stores/vault";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      vaultTeamUpgrade: vi.fn(async () => {}),
      vaultStatus: vi.fn(async () => ({ unlocked: true, path: "p", name: "n", recovery: null })),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
    },
  };
});

beforeEach(() => vi.clearAllMocks());

test("accept_and_decline_call_team_upgrade", async () => {
  const user = userEvent.setup();
  useVault.setState({ saveProblem: "upgrade" });
  const { unmount } = render(<TeamUpgradeDialog />);
  expect(
    screen.getByText(
      "This vault will be converted for team use. Afterwards only RAK 1.2 and newer can open it. Convert?",
    ),
  ).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Yes" }));
  expect(api.vaultTeamUpgrade).toHaveBeenCalledWith(true);
  expect(useVault.getState().saveProblem).toBeNull();
  unmount();

  useVault.setState({ saveProblem: "upgrade" });
  render(<TeamUpgradeDialog />);
  await user.click(screen.getByRole("button", { name: "No" }));
  expect(api.vaultTeamUpgrade).toHaveBeenLastCalledWith(false);
  expect(api.vaultTeamUpgrade).toHaveBeenCalledTimes(2);
  expect(useVault.getState().saveProblem).toBeNull();
});
