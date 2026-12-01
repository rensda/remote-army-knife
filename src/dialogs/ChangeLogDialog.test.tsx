import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import ChangeLogDialog from "./ChangeLogDialog";
import { api } from "../api";
import { useVault } from "../stores/vault";
import type { ChangeEntry } from "../types";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, changesList: vi.fn() } };
});

const entry = (o: Partial<ChangeEntry>): ChangeEntry => ({
  id: "x",
  atMs: 1_767_225_600_000,
  who: "anna@pc1",
  record: "session",
  recordId: "s1",
  name: "Web",
  action: "changed",
  fields: [],
  ...o,
});

const LOG: ChangeEntry[] = [
  entry({ id: "3", atMs: 1_767_225_700_000, name: "Alpha", action: "changed", fields: ["password", "zzz"] }),
  entry({ id: "2", atMs: 1_767_225_600_000, who: "bert@pc2", name: "Beta", recordId: "s2", action: "created" }),
  entry({ id: "1", atMs: 1_767_225_500_000, name: "Alpha", action: "deleted" }),
  entry({ id: "0", record: "vault", recordId: "v", name: "backup.rak", action: "restored" }),
];

beforeEach(() => {
  vi.mocked(api.changesList).mockResolvedValue(LOG);
  useVault.setState({ status: { unlocked: true, path: "v", name: "main", recovery: null, team: true } });
});

test("lists entries newest first with local time, who, action, name and fields", async () => {
  render(<ChangeLogDialog onClose={vi.fn()} />);
  const rows = (await screen.findAllByRole("row")).slice(1);
  expect(rows).toHaveLength(4);
  const first = within(rows[0]).getAllByRole("cell");
  expect(first[0]).toHaveTextContent(new Date(1_767_225_700_000).toLocaleString("en"));
  expect(first[1]).toHaveTextContent("anna@pc1");
  expect(first[2]).toHaveTextContent("changed");
  expect(first[3]).toHaveTextContent("Alpha");
  expect(within(rows[1]).getByText("created")).toBeInTheDocument();
  expect(within(rows[3]).getByText("restored from backup")).toBeInTheDocument();
});

test("text filter matches name, who and field labels", async () => {
  const user = userEvent.setup();
  render(<ChangeLogDialog onClose={vi.fn()} />);
  await screen.findByText("Beta");
  const filter = screen.getByRole("textbox", { name: "Filter" });
  await user.type(filter, "bert");
  expect(screen.getAllByRole("row")).toHaveLength(2);
  await user.clear(filter);
  await user.type(filter, "password");
  expect(screen.getAllByRole("row")).toHaveLength(2);
  expect(screen.getByText("Alpha")).toBeInTheDocument();
  await user.clear(filter);
  await user.type(filter, "beta");
  expect(screen.getAllByRole("row")).toHaveLength(2);
});

test("sessionId shows only that session's entries, deleted ones included", async () => {
  render(<ChangeLogDialog sessionId="s1" onClose={vi.fn()} />);
  await screen.findAllByRole("row");
  const rows = screen.getAllByRole("row").slice(1);
  expect(rows).toHaveLength(2);
  expect(screen.queryByText("Beta")).not.toBeInTheDocument();
  expect(screen.getByText("deleted")).toBeInTheDocument();
});

test("field keys are shown as labels, unknown keys as the key itself", async () => {
  render(<ChangeLogDialog onClose={vi.fn()} />);
  expect(await screen.findByText("Password, zzz")).toBeInTheDocument();
});

test("empty log shows the empty text", async () => {
  vi.mocked(api.changesList).mockResolvedValue([]);
  render(<ChangeLogDialog onClose={vi.fn()} />);
  expect(await screen.findByText("No changes recorded yet.")).toBeInTheDocument();
});

test("a personal vault says the log is kept for team vaults only", async () => {
  vi.mocked(api.changesList).mockResolvedValue([]);
  useVault.setState({ status: { unlocked: true, path: "v", name: "main", recovery: null, team: false } });
  render(<ChangeLogDialog onClose={vi.fn()} />);
  expect(await screen.findByText("The change log is kept only for team vaults.")).toBeInTheDocument();
  expect(screen.queryByText("No changes recorded yet.")).not.toBeInTheDocument();
});
