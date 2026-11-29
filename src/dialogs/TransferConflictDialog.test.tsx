import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import TransferConflictDialog from "./TransferConflictDialog";
import { api } from "../api";
import { useSshPrompts, type TransferConflictEvent } from "../stores/sshPrompts";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, promptAnswer: vi.fn(async () => true) } };
});

const ev = (isDir = false): TransferConflictEvent => ({ type: "transferConflict", promptId: 7, id: 1, name: "a.txt", isDir });

beforeEach(() => {
  vi.mocked(api.promptAnswer).mockClear();
  useSshPrompts.setState({ byTab: { t1: [ev()] } });
});

test("keep both with apply-to-all sends conflict answer", async () => {
  render(<TransferConflictDialog event={ev()} />);
  expect(screen.getByRole("dialog")).toHaveTextContent("a.txt");
  await userEvent.click(screen.getByRole("checkbox"));
  await userEvent.click(screen.getByRole("button", { name: "Keep both" }));
  expect(api.promptAnswer).toHaveBeenCalledWith(7, { kind: "conflict", choice: "keepboth", all: true });
  expect(useSshPrompts.getState().byTab.t1).toEqual([]);
});

test("closing the dialog cancels the transfer", async () => {
  render(<TransferConflictDialog event={ev()} />);
  await userEvent.keyboard("{Escape}");
  expect(api.promptAnswer).toHaveBeenCalledWith(7, { kind: "conflict", choice: "cancel", all: false });
});

test("for folders overwrite is called merge", () => {
  render(<TransferConflictDialog event={ev(true)} />);
  expect(screen.getByRole("button", { name: "Merge" })).toBeInTheDocument();
});
