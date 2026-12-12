import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import AuditLogDialog from "./AuditLogDialog";
import { api, ApiError } from "../api";
import { useVault } from "../stores/vault";
import type { AuditEntry } from "../types";

vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      auditList: vi.fn(),
      auditWho: vi.fn(async () => ["anna@PC1", "ben@PC2"]),
      auditExport: vi.fn(async () => {}),
      auditAcknowledge: vi.fn(async () => {}),
      auditPolicyGet: vi.fn(),
      auditPolicySet: vi.fn(async () => {}),
      vaultPickNew: vi.fn(async () => "D:/x/aenderungsprotokoll.csv"),
      vaultStatus: vi.fn(async () => ({ unlocked: true, path: "p", name: "n", recovery: null })),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
    },
  };
});

const entry = (over: Partial<AuditEntry>): AuditEntry => ({
  seq: 1,
  atMs: Date.UTC(2026, 10, 1, 12, 0),
  who: "anna@PC1",
  action: "Changed",
  kind: "Session",
  record: "r1",
  name: "web01",
  fields: [],
  note: null,
  prev: "00",
  hash: "11",
  ...over,
});

const LOG: AuditEntry[] = [
  entry({ seq: 2, name: "newest", who: "ben@PC2", fields: [{ field: "host", old: "a", new: "b", secret: false }] }),
  entry({ seq: 1, name: "oldest" }),
];

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(api.auditList).mockResolvedValue(LOG);
  vi.mocked(api.auditWho).mockResolvedValue(["anna@PC1", "ben@PC2"]);
  vi.mocked(api.vaultPickNew).mockResolvedValue("D:/x/aenderungsprotokoll.csv");
  useVault.setState({ status: { unlocked: true, path: "p", name: "n", recovery: null } });
});

test("AuditLogDialog lists entries newest first and filters by user and period", async () => {
  const user = userEvent.setup();
  render(<AuditLogDialog onClose={() => {}} />);
  const rows = await screen.findAllByTestId("audit-row");
  expect(rows[0]).toHaveTextContent("newest");
  expect(rows[1]).toHaveTextContent("oldest");
  expect(within(rows[0]).getByText("Host: a → b")).toBeInTheDocument();
  expect(api.auditList).toHaveBeenLastCalledWith({});

  await user.selectOptions(screen.getByLabelText("User"), "ben@PC2");
  await waitFor(() => expect(api.auditList).toHaveBeenLastCalledWith({ who: "ben@PC2" }));

  await user.type(screen.getByLabelText("From"), "2026-11-01");
  await user.type(screen.getByLabelText("To"), "2026-11-30");
  await waitFor(() => {
    const f = vi.mocked(api.auditList).mock.calls.at(-1)![0];
    expect(f.who).toBe("ben@PC2");
    expect(f.fromMs).toBe(new Date(2026, 10, 1, 0, 0, 0, 0).getTime());
    expect(f.toMs).toBe(new Date(2026, 10, 30, 23, 59, 59, 999).getTime());
  });
});

test("a late answer for an older filter does not replace the newer list", async () => {
  const user = userEvent.setup();
  let answerOld!: (v: AuditEntry[]) => void;
  vi.mocked(api.auditList)
    .mockResolvedValueOnce(LOG)
    .mockImplementationOnce(() => new Promise((r) => (answerOld = r)))
    .mockResolvedValue([entry({ seq: 3, name: "anna only", who: "anna@PC1" })]);
  render(<AuditLogDialog onClose={() => {}} />);
  await screen.findAllByTestId("audit-row");
  await user.selectOptions(screen.getByLabelText("User"), "ben@PC2");
  await user.selectOptions(screen.getByLabelText("User"), "anna@PC1");
  await waitFor(() => expect(screen.getByTestId("audit-row")).toHaveTextContent("anna only"));
  answerOld(LOG);
  await new Promise((r) => setTimeout(r, 0));
  expect(screen.getAllByTestId("audit-row")).toHaveLength(1);
  expect(screen.getByTestId("audit-row")).toHaveTextContent("anna only");
});

test("shows the integrity warning with Hinweis gesehen calling auditAcknowledge", async () => {
  const user = userEvent.setup();
  useVault.setState({
    status: { unlocked: true, path: "p", name: "n", recovery: null, auditWarning: { kind: "broken", seq: 7 } },
  });
  render(<AuditLogDialog onClose={() => {}} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("7");
  expect(screen.getByText("Every computer acknowledges a warning itself.")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Warning seen" }));
  expect(api.auditAcknowledge).toHaveBeenCalledTimes(1);
});

test("declined acknowledgement is a quiet cancel", async () => {
  const user = userEvent.setup();
  vi.mocked(api.auditAcknowledge).mockRejectedValueOnce(new ApiError("audit.cancelled"));
  useVault.setState({
    status: { unlocked: true, path: "p", name: "n", recovery: null, auditWarning: { kind: "markMissing", seq: 3 } },
  });
  render(<AuditLogDialog onClose={() => {}} />);
  await user.click(await screen.findByRole("button", { name: "Warning seen" }));
  await waitFor(() => expect(api.auditAcknowledge).toHaveBeenCalled());
  expect(document.querySelector(".error-text")).toBeNull();
});

test("export buttons call auditExport after the core picker", async () => {
  const user = userEvent.setup();
  render(<AuditLogDialog onClose={() => {}} />);
  await screen.findAllByTestId("audit-row");
  await user.click(screen.getByRole("button", { name: "Export as CSV…" }));
  expect(api.vaultPickNew).toHaveBeenCalledWith("audit-export", "aenderungsprotokoll.csv");
  await waitFor(() => expect(api.auditExport).toHaveBeenCalledWith({}, "csv", "D:/x/aenderungsprotokoll.csv"));

  vi.mocked(api.vaultPickNew).mockResolvedValueOnce("D:/x/aenderungsprotokoll.json");
  await user.click(screen.getByRole("button", { name: "Export as JSON…" }));
  expect(api.vaultPickNew).toHaveBeenLastCalledWith("audit-export", "aenderungsprotokoll.json");
  await waitFor(() => expect(api.auditExport).toHaveBeenLastCalledWith({}, "json", "D:/x/aenderungsprotokoll.json"));

  // picker cancelled: nothing exported
  vi.mocked(api.vaultPickNew).mockResolvedValueOnce(null);
  await user.click(screen.getByRole("button", { name: "Export as CSV…" }));
  expect(api.auditExport).toHaveBeenCalledTimes(2);
});

test("secret field changes render as Passwort geändert without values", async () => {
  vi.mocked(api.auditList).mockResolvedValue([
    entry({
      fields: [
        { field: "password", old: null, new: null, secret: true },
        { field: "passphrase", old: null, new: null, secret: true },
        { field: "key", old: null, new: null, secret: true },
        { field: "notes", old: null, new: null, secret: false },
        { field: "weird_key", old: "1", new: "2", secret: false },
      ],
    }),
  ]);
  render(<AuditLogDialog onClose={() => {}} />);
  const row = await screen.findByTestId("audit-row");
  expect(within(row).getByText("Password changed")).toBeInTheDocument();
  expect(within(row).getByText("Passphrase changed")).toBeInTheDocument();
  expect(within(row).getByText("Key changed")).toBeInTheDocument();
  expect(within(row).getByText("Notes changed")).toBeInTheDocument();
  expect(within(row).getByText("weird_key: 1 → 2")).toBeInTheDocument();
});

test("shows the honest limit of the log", async () => {
  render(<AuditLogDialog onClose={() => {}} />);
  expect(await screen.findByText(/reported by each computer itself/)).toBeInTheDocument();
});

test("the text filter narrows the rows by name, user, action and field name", async () => {
  const user = userEvent.setup();
  vi.mocked(api.auditList).mockResolvedValue([
    entry({ seq: 3, name: "Alpha", who: "anna@PC1", action: "Created" }),
    entry({ seq: 2, name: "Bravo", who: "ben@PC2", fields: [{ field: "port", old: "22", new: "2222", secret: false }] }),
    entry({ seq: 1, name: "Charlie", who: "anna@PC1", fields: [{ field: "password", old: null, new: null, secret: true }] }),
  ]);
  render(<AuditLogDialog onClose={() => {}} />);
  expect(await screen.findAllByTestId("audit-row")).toHaveLength(3);
  const box = screen.getByLabelText("Filter");
  const shown = () => screen.queryAllByTestId("audit-row").map((r) => r.textContent ?? "");

  await user.type(box, "bRaV");
  expect(shown()).toHaveLength(1);
  expect(shown()[0]).toContain("Bravo");

  await user.clear(box);
  await user.type(box, "ben@");
  expect(shown()).toHaveLength(1);

  await user.clear(box);
  await user.type(box, "created");
  expect(shown()).toHaveLength(1);
  expect(shown()[0]).toContain("Alpha");

  await user.clear(box);
  await user.type(box, "password");
  expect(shown()).toHaveLength(1);
  expect(shown()[0]).toContain("Charlie");
  expect(shown()[0]).toContain("Password changed");

  await user.clear(box);
  await user.type(box, "2222"); // values are not searched
  expect(screen.queryAllByTestId("audit-row")).toHaveLength(0);
  expect(screen.getByText("No entries.")).toBeInTheDocument();
  // The server filter is untouched by the text.
  expect(api.auditList).toHaveBeenLastCalledWith({});
});

test("with a recordId the list and the export are filtered to that session and the title names it", async () => {
  const user = userEvent.setup();
  render(<AuditLogDialog recordId="r1" recordName="web01" onClose={() => {}} />);
  expect(await screen.findByRole("dialog", { name: "History: web01" })).toBeInTheDocument();
  expect(api.auditList).toHaveBeenLastCalledWith({ record: "r1" });
  await user.click(screen.getByRole("button", { name: "Export as CSV…" }));
  await waitFor(() => expect(api.auditExport).toHaveBeenCalledWith({ record: "r1" }, "csv", "D:/x/aenderungsprotokoll.csv"));
});
