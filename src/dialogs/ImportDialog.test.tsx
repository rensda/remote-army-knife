import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import ImportDialog, { ExportSessionsDialog } from "./ImportDialog";
import { api, ApiError } from "../api";
import { useVault } from "../stores/vault";
import en from "../locales/en.json";
import de from "../locales/de.json";
import fr from "../locales/fr.json";
import es from "../locales/es.json";
import it from "../locales/it.json";
import type { ImportPreview } from "../types";
import importRs from "../../src-tauri/src/import.rs?raw";
import parseRs from "../../src-tauri/src/sessions_xml/parse.rs?raw";

// The vault service and the commands, split into modules by area.
const coreRs = import.meta.glob<string>(["../../src-tauri/src/service/*.rs", "../../src-tauri/src/commands/*.rs"], {
  query: "?raw",
  import: "default",
  eager: true,
});

vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      sessionsImportPreview: vi.fn(),
      sessionsImportApply: vi.fn(),
      sessionsExport: vi.fn(async () => {}),
      vaultPickNew: vi.fn(async () => "D:/x/sitzungen.xml"),
      vaultStatus: vi.fn(async () => ({ unlocked: true, path: "p", name: "n", recovery: null })),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
    },
  };
});

const preview = (over: Partial<ImportPreview> = {}): ImportPreview => ({
  created: 2,
  changed: 1,
  deleted: [],
  unchanged: 5,
  changes: [],
  warnings: [],
  errors: [],
  token: "tok-1",
  ...over,
});

const previewMock = vi.mocked(api.sessionsImportPreview);
const applyMock = vi.mocked(api.sessionsImportApply);

beforeEach(() => {
  vi.clearAllMocks();
  previewMock.mockResolvedValue(preview());
  applyMock.mockResolvedValue({ created: 2, changed: 1, deleted: 0 });
  useVault.setState({ status: { unlocked: true, path: "p", name: "n", recovery: null } });
});

const open = (scope: string | null = null) =>
  render(<ImportDialog path="D:/x/list.xml" scopeFolderId={scope} scopeName={scope ? "Kunden" : null} onClose={() => {}} />);

test("import shows counts, errors with line numbers and blocks apply on errors", async () => {
  previewMock.mockResolvedValue(
    preview({
      token: "",
      errors: [
        { line: 7, key: "import.error.unknown_attribute", detail: "prot" },
        { line: 12, key: "import.error.duplicate_id", detail: "abc" },
      ],
    }),
  );
  open();
  expect(await screen.findByText("New: 2")).toBeInTheDocument();
  expect(screen.getByText("Changed: 1")).toBeInTheDocument();
  expect(screen.getByText("Deleted: 0")).toBeInTheDocument();
  expect(screen.getByText("Unchanged: 5")).toBeInTheDocument();
  expect(screen.getByText(/Line 7: Unknown attribute “prot”/)).toBeInTheDocument();
  expect(screen.getByText(/Line 12: The id abc is used twice/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Import" })).toBeDisabled();
});

test("merge mode is preselected; sync needs the checkbox", async () => {
  open("f1");
  await screen.findByText("New: 2");
  const box = screen.getByRole("switch", { name: "Also delete what is missing from the file" });
  expect(box).not.toBeChecked();
  expect(screen.getByText("Only add and change")).toBeInTheDocument();
  expect(previewMock).toHaveBeenLastCalledWith("D:/x/list.xml", "merge", "f1");
  await userEvent.click(box);
  await waitFor(() => expect(previewMock).toHaveBeenLastCalledWith("D:/x/list.xml", "sync", "f1"));
});

test("sync lists the sessions to be deleted by name", async () => {
  previewMock.mockImplementation(async (_p, mode) =>
    mode === "sync" ? preview({ deleted: ["alt-server", "Backup/"], token: "tok-2" }) : preview(),
  );
  open();
  await screen.findByText("New: 2");
  expect(screen.queryByText("alt-server")).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole("switch", { name: "Also delete what is missing from the file" }));
  expect(await screen.findByText("alt-server")).toBeInTheDocument();
  expect(screen.getByText("Backup/")).toBeInTheDocument();
});

test("apply calls sessionsImportApply with the preview token", async () => {
  previewMock.mockResolvedValue(
    preview({
      warnings: [{ line: 3, key: "import.warning.password_removed", detail: "web01" }],
      changes: [{ line: 3, name: "web01", fields: ["host", "port"] }],
    }),
  );
  open();
  expect(await screen.findByText(/stored password of “web01” will be removed/)).toBeInTheDocument();
  expect(screen.getByText("web01: host, port")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Import" }));
  await waitFor(() => expect(applyMock).toHaveBeenCalledWith("tok-1"));
  expect(await screen.findByText(/Import finished: 2 new, 1 changed, 0 deleted/)).toBeInTheDocument();
});

test("a session whose VM the connection refuses is named, and the file can still be imported", async () => {
  previewMock.mockResolvedValue(preview({ warnings: [{ line: 4, key: "import.warning.hyperv_vm", detail: "console" }] }));
  open();
  expect(await screen.findByText(/“console” names no valid VM/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Import" })).toBeEnabled();
});

test("a declined native confirmation keeps the dialog open without an error", async () => {
  applyMock.mockRejectedValue(new ApiError("import.cancelled"));
  open();
  await userEvent.click(await screen.findByRole("button", { name: "Import" }));
  await waitFor(() => expect(applyMock).toHaveBeenCalled());
  expect(screen.queryByText("Import cancelled.")).not.toBeInTheDocument();
  expect(screen.getByRole("dialog")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Import" })).toBeEnabled();
});

test("a stale preview offers to refresh it", async () => {
  applyMock.mockRejectedValue(new ApiError("import.stale"));
  open();
  await userEvent.click(await screen.findByRole("button", { name: "Import" }));
  expect(await screen.findByText(/changed since the preview/)).toBeInTheDocument();
  previewMock.mockResolvedValue(preview({ token: "tok-9" }));
  await userEvent.click(screen.getByRole("button", { name: "Refresh preview" }));
  await waitFor(() => expect(previewMock).toHaveBeenCalledTimes(2));
  applyMock.mockResolvedValue({ created: 0, changed: 0, deleted: 0 });
  await userEvent.click(screen.getByRole("button", { name: "Import" }));
  await waitFor(() => expect(applyMock).toHaveBeenLastCalledWith("tok-9"));
});

test("an unsaved change tells the user to save first", async () => {
  applyMock.mockRejectedValue(new ApiError("import.unsaved"));
  open();
  await userEvent.click(await screen.findByRole("button", { name: "Import" }));
  expect(await screen.findByText(/still waiting to be saved/)).toBeInTheDocument();
});

test("export dialog shows the network-map sentence", async () => {
  render(<ExportSessionsDialog folder={null} onClose={() => {}} />);
  expect(
    screen.getByText("The file contains no passwords, but host names, addresses, user names and notes – it is a map of your network."),
  ).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Export…" }));
  await waitFor(() => expect(api.vaultPickNew).toHaveBeenCalledWith("sessions-export", "sitzungen.xml"));
  expect(api.sessionsExport).toHaveBeenCalledWith("D:/x/sitzungen.xml", null);
});

test("folder export proposes the sanitised folder name and passes the folder id", async () => {
  render(<ExportSessionsDialog folder={{ id: "f1", name: "Kunde: A/B" }} onClose={() => {}} />);
  await userEvent.click(screen.getByRole("button", { name: "Export…" }));
  await waitFor(() => expect(api.vaultPickNew).toHaveBeenCalledWith("sessions-export", "Kunde_ A_B.xml"));
  expect(api.sessionsExport).toHaveBeenCalledWith("D:/x/sitzungen.xml", "f1");
});

test("every import code the core can return has a string in all five languages", () => {
  const call = /(?:self\.(err|error|warn|fatal)|\bone)\([^,()]*(?:\([^()]*\))?[^,()]*,\s*"([a-z_]+)"/g;
  const keys = new Set<string>();
  for (const full of [importRs, parseRs]) {
    const src = full.split("#[cfg(test)]")[0];
    for (const m of src.matchAll(call)) keys.add(`import.${m[1] === "warn" ? "warning" : "error"}.${m[2]}`);
    for (const m of src.matchAll(/Err\(\("([a-z_]+)"/g)) keys.add(`import.error.${m[1]}`);
  }
  for (const src of Object.values(coreRs)) {
    for (const m of src.matchAll(/"import\.([a-z_]+)"/g)) keys.add(`errors.import.${m[1]}`);
  }
  expect(keys.size).toBeGreaterThan(20);
  const look = (o: unknown, path: string) =>
    path.split(".").reduce<unknown>((a, k) => (a as Record<string, unknown> | undefined)?.[k], o);
  for (const [name, l] of Object.entries({ en, de, fr, es, it })) {
    for (const k of keys) expect(typeof look(l, k), `${name}: ${k}`).toBe("string");
  }
});
