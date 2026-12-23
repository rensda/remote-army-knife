import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import Format4Dialog from "./Format4Dialog";
import { api } from "../api";
import { saveProblemOf, useVault } from "../stores/vault";

vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      vaultProblemCleared: vi.fn(async () => {}),
      vaultFormat4Upgrade: vi.fn(async () => {}),
      vaultStatus: vi.fn(async () => ({ unlocked: true, path: "p", name: "n", recovery: null })),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
    },
  };
});

beforeEach(() => vi.clearAllMocks());

test("Format4Dialog accept/decline call vaultFormat4Upgrade", async () => {
  const user = userEvent.setup();
  useVault.setState({ saveProblem: "format4" });
  const { unmount } = render(<Format4Dialog />);
  expect(
    screen.getByText(
      "This vault will be converted for RAK 1.5. Colleagues with RAK 1.4 or older cannot open it afterwards until they update.",
    ),
  ).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Yes" }));
  expect(api.vaultFormat4Upgrade).toHaveBeenCalledWith(true);
  expect(useVault.getState().saveProblem).toBeNull();
  unmount();

  useVault.setState({ saveProblem: "format4" });
  render(<Format4Dialog />);
  await user.click(screen.getByRole("button", { name: "No" }));
  expect(api.vaultFormat4Upgrade).toHaveBeenLastCalledWith(false);
  expect(useVault.getState().saveProblem).toBeNull();
});

test("later keeps the question for the next save", async () => {
  const user = userEvent.setup();
  useVault.setState({ saveProblem: "format4" });
  render(<Format4Dialog />);
  await user.click(screen.getByRole("button", { name: "Decide later" }));
  expect(api.vaultFormat4Upgrade).not.toHaveBeenCalled();
  expect(useVault.getState().saveProblem).toBeNull();
});

test("the format-4 save error opens this dialog", () => {
  expect(saveProblemOf("vault.format4_question")).toBe("format4");
});

test("a save that also needs format 5 names RAK 1.6 and 1.5 colleagues", async () => {
  const user = userEvent.setup();
  expect(saveProblemOf("vault.format5_question")).toBe("format5");
  useVault.setState({ saveProblem: "format5" });
  render(<Format4Dialog version={5} />);
  expect(
    screen.getByText(
      "This vault will be converted for RAK 1.6. Colleagues with RAK 1.5 or older cannot open it afterwards until they update.",
    ),
  ).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Yes" }));
  expect(api.vaultFormat4Upgrade).toHaveBeenCalledWith(true);
});

test("an Enter meant for something else does not convert the vault", async () => {
  useVault.setState({ saveProblem: "format4" });
  render(<Format4Dialog />);
  expect(screen.getByRole("button", { name: "Decide later" })).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  expect(api.vaultFormat4Upgrade).not.toHaveBeenCalled();
});
