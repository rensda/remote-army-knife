import { tabCommands } from "../stores/tabCommands";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import FileTab from "./FileTab";
import { api, ApiError } from "../api";
import { useTabs, type Tab } from "../stores/tabs";
import { useVault } from "../stores/vault";
import type { Entry, Listing, SshEvent, TransferEvent } from "../types";

const listeners = vi.hoisted(() => ({}) as Record<string, (e: { payload: unknown }) => void>);
const targets = vi.hoisted(() => ({}) as Record<string, unknown>);

vi.mock("@tauri-apps/api/window", () => ({ getCurrentWindow: () => ({ label: "tab-7" }) }));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  Channel: class {
    onmessage: (m: unknown) => void = () => {};
  },
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: (e: { payload: unknown }) => void, options?: { target?: unknown }) => {
    listeners[name] = cb;
    targets[name] = options?.target;
    return () => {
      delete listeners[name];
    };
  }),
}));

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      filesConnect: vi.fn(async () => {}),
      sessionConfirmTarget: vi.fn(async () => true),
      filesList: vi.fn(),
      filesMkdir: vi.fn(async () => {}),
      filesRename: vi.fn(async () => {}),
      filesDelete: vi.fn(async () => 1),
      filesDownload: vi.fn(async () => 1),
      filesUploadPick: vi.fn(async () => 5),
      filesUploadDrop: vi.fn(async () => 6),
      filesCancel: vi.fn(async () => {}),
      filesClose: vi.fn(async () => {}),
    },
  };
});

const entry = (name: string, kind: Entry["kind"] = "file", size = 10): Entry => ({
  name,
  kind,
  size,
  modified: 1_700_000_000,
  mode: kind === "dir" ? 0o40755 : 0o100644,
  linkTargetKind: null,
});

const listings: Record<string, Listing> = {
  "": { path: "/home/u", entries: [entry("docs", "dir"), entry("a.txt"), entry("b.txt")] },
  "/home/u": { path: "/home/u", entries: [entry("docs", "dir"), entry("a.txt"), entry("b.txt")] },
  "/home/u/docs": { path: "/home/u/docs", entries: [entry("inner.pdf")] },
  "/home": { path: "/home", entries: [entry("u", "dir")] },
};

const tab: Tab = { id: "t1", sessionId: "s1", protocol: "sftp", title: "files", state: "placeholder" };

beforeEach(() => {
  vi.mocked(api.filesList).mockReset();
  vi.mocked(api.filesList).mockImplementation(async (_tab, path) => {
    const l = listings[path];
    if (!l) throw new ApiError("files.not_found");
    return l;
  });
  vi.mocked(api.filesConnect).mockImplementation(async (args) => {
    (args.events as unknown as { onmessage: (e: SshEvent) => void }).onmessage({ type: "connected", legacy: false, mode: "sftp" });
  });
  useTabs.setState({ tabs: [tab], activeId: "t1" });
  useVault.setState({ status: { unlocked: true, path: "v", name: "v", recovery: null } });
});

/** Like MainWindow: the tab prop comes from the store, so state updates re-render. */
function Harness() {
  const current = useTabs((s) => s.tabs[0]);
  return <FileTab tab={current} />;
}

async function connected() {
  render(<Harness />);
  await screen.findByText("a.txt");
}

test("lists home after connect and navigates into a folder on double click", async () => {
  await connected();
  expect(api.filesList).toHaveBeenCalledWith("t1", "");
  expect(screen.getByDisplayValue("/home/u")).toBeInTheDocument();
  expect(useTabs.getState().tabs[0].state).toBe("connected");
  fireEvent.doubleClick(screen.getByText("docs"));
  await screen.findByText("inner.pdf");
  expect(api.filesList).toHaveBeenLastCalledWith("t1", "/home/u/docs");
  await userEvent.click(screen.getByRole("button", { name: "Up" }));
  await screen.findByText("a.txt");
  expect(api.filesList).toHaveBeenLastCalledWith("t1", "/home/u");
  await userEvent.click(screen.getByRole("button", { name: "Up" }));
  await screen.findByText("u");
});

test("shows permissions and sizes", async () => {
  await connected();
  const row = screen.getByText("docs").closest("[role=row]") as HTMLElement;
  expect(within(row).getByText("drwxr-xr-x")).toBeInTheDocument();
  const file = screen.getByText("a.txt").closest("[role=row]") as HTMLElement;
  expect(within(file).getByText("10 B")).toBeInTheDocument();
});

test("path field navigates on Enter and shows error code on failure", async () => {
  await connected();
  const input = screen.getByLabelText("Path");
  await userEvent.clear(input);
  await userEvent.type(input, "/nope");
  // Enter that only confirms a word of an input method
  vi.mocked(api.filesList).mockClear();
  fireEvent.keyDown(input, { key: "Enter", keyCode: 229 });
  expect(api.filesList).not.toHaveBeenCalled();
  await userEvent.type(input, "{Enter}");
  expect(await screen.findByText("The file or folder does not exist.")).toBeInTheDocument();
  // the old listing stays
  expect(screen.getByText("a.txt")).toBeInTheDocument();
});

test("double click on a file downloads it", async () => {
  await connected();
  fireEvent.doubleClick(screen.getByText("a.txt"));
  await waitFor(() => expect(api.filesDownload).toHaveBeenCalledWith("t1", ["/home/u/a.txt"]));
});

test("delete asks with count and calls filesDelete", async () => {
  await connected();
  fireEvent.click(screen.getByText("a.txt"));
  fireEvent.click(screen.getByText("b.txt"), { ctrlKey: true });
  fireEvent.keyDown(screen.getByRole("grid"), { key: "Delete" });
  const dialog = await screen.findByRole("dialog");
  expect(dialog).toHaveTextContent("2");
  await userEvent.click(within(dialog).getByRole("button", { name: "Yes" }));
  await waitFor(() => expect(api.filesDelete).toHaveBeenCalledWith("t1", ["/home/u/a.txt", "/home/u/b.txt"]));
});

test("rename via F2 calls filesRename with dir, from, to", async () => {
  await connected();
  await userEvent.click(screen.getByText("a.txt"));
  fireEvent.keyDown(screen.getByRole("grid"), { key: "F2" });
  const dialog = await screen.findByRole("dialog");
  const input = within(dialog).getByRole("textbox");
  await userEvent.clear(input);
  await userEvent.type(input, "c.txt{Enter}");
  await waitFor(() => expect(api.filesRename).toHaveBeenCalledWith("t1", "/home/u", "a.txt", "c.txt"));
});

test("new folder calls filesMkdir in the current dir", async () => {
  await connected();
  await userEvent.click(screen.getByRole("button", { name: "New folder" }));
  const dialog = await screen.findByRole("dialog");
  await userEvent.type(within(dialog).getByRole("textbox"), "neu{Enter}");
  await waitFor(() => expect(api.filesMkdir).toHaveBeenCalledWith("t1", "/home/u", "neu"));
});

test("upload button calls filesUploadPick with current dir", async () => {
  await connected();
  await userEvent.click(screen.getByRole("button", { name: "Upload files…" }));
  expect(api.filesUploadPick).toHaveBeenCalledWith("t1", "/home/u", false);
  await userEvent.click(screen.getByRole("button", { name: "Upload folder…" }));
  expect(api.filesUploadPick).toHaveBeenCalledWith("t1", "/home/u", true);
});

test("renders_only_visible_rows", async () => {
  const many = Array.from({ length: 10_000 }, (_, i) => entry(`f${i}.txt`));
  vi.mocked(api.filesList).mockResolvedValue({ path: "/big", entries: many });
  render(<Harness />);
  await screen.findByText("f0.txt");
  expect(screen.getAllByRole("row").length).toBeLessThan(100);
});

test("disconnect shows reconnect overlay", async () => {
  let events: { onmessage: (e: SshEvent) => void } | null = null;
  vi.mocked(api.filesConnect).mockImplementation(async (args) => {
    events = args.events as unknown as typeof events;
    events!.onmessage({ type: "connected", legacy: false, mode: "scp" });
  });
  await connected();
  expect(useTabs.getState().tabs[0].info?.mode).toBe("scp");
  act(() => events!.onmessage({ type: "closed", reason: "network", message: "reset" }));
  expect(await screen.findByRole("button", { name: "Reconnect" })).toBeInTheDocument();
});

// ----- transfers, drop ---------------------------------------------------------------------

function captureTransfers(): () => (e: TransferEvent) => void {
  let sink: { onmessage: (e: TransferEvent) => void } | null = null;
  vi.mocked(api.filesConnect).mockImplementation(async (args) => {
    sink = args.transfers as unknown as typeof sink;
    (args.events as unknown as { onmessage: (e: SshEvent) => void }).onmessage({ type: "connected", legacy: false, mode: "sftp" });
  });
  return () => (e) => act(() => sink!.onmessage(e));
}

test("finished upload into current dir refreshes the list", async () => {
  const send = captureTransfers();
  await connected();
  await userEvent.click(screen.getByRole("button", { name: "Upload files…" }));
  const calls = vi.mocked(api.filesList).mock.calls.length;
  send()({ type: "queued", id: 5, direction: "up", label: "x.bin" });
  send()({ type: "finished", id: 5, files: 1, skipped: 0 });
  await waitFor(() => expect(vi.mocked(api.filesList).mock.calls.length).toBe(calls + 1));
  expect(api.filesList).toHaveBeenLastCalledWith("t1", "/home/u");
});

test("transfer rows show progress and can be cancelled", async () => {
  const send = captureTransfers();
  await connected();
  send()({ type: "queued", id: 9, direction: "down", label: "big.iso" });
  send()({ type: "progress", id: 9, doneBytes: 25, totalBytes: 100, file: "big.iso" });
  const row = screen.getByText("big.iso").closest("li") as HTMLElement;
  expect(within(row).getByText("25%")).toBeInTheDocument();
  await userEvent.click(within(row).getByRole("button", { name: "Cancel transfer" }));
  expect(api.filesCancel).toHaveBeenCalledWith("t1", 9);
  send()({ type: "failed", id: 9, code: "files.remote_io", file: "big.iso" });
  expect(within(row).getByText(/The server reported an error/)).toBeInTheDocument();
});

test("conflict questions go to the prompt store", async () => {
  const send = captureTransfers();
  await connected();
  const { useSshPrompts } = await import("../stores/sshPrompts");
  send()({ type: "conflict", promptId: 3, id: 1, name: "a.txt", isDir: false });
  expect(useSshPrompts.getState().byTab.t1).toEqual([{ type: "transferConflict", promptId: 3, id: 1, name: "a.txt", isDir: false }]);
});

test("explorer drop on the tab uploads into the current dir", async () => {
  await connected();
  const root = document.querySelector("[data-file-drop-tab]") as HTMLElement;
  expect(root.dataset.fileDropDir).toBe("/home/u");
  Object.defineProperty(document, "elementFromPoint", { value: vi.fn(() => root), configurable: true, writable: true });
  await waitFor(() => expect(listeners["files-dropped"]).toBeDefined());
  act(() => listeners["files-dropped"]({ payload: { dropId: 3, x: 5, y: 5, count: 1 } }));
  await waitFor(() => expect(api.filesUploadDrop).toHaveBeenCalledWith("t1", 3, "/home/u"));
});

// A listener without a target hears the drops of every window, even those sent to one label.
test("drop events are heard only from the tab's own window", async () => {
  await connected();
  await waitFor(() => expect(listeners["files-drag-leave"]).toBeDefined());
  expect(targets).toMatchObject({
    "files-dropped": "tab-7",
    "files-drag-over": "tab-7",
    "files-drag-leave": "tab-7",
  });
});

// ----- review fixes -------------------------------------------------------------------------

test("rows fill the list after the window grows", async () => {
  let notify: (() => void) | null = null;
  const RO = class {
    constructor(cb: () => void) {
      notify = cb;
    }
    observe() {}
    disconnect() {}
  };
  vi.stubGlobal("ResizeObserver", RO);
  const many = Array.from({ length: 500 }, (_, i) => entry(`f${i}.txt`));
  vi.mocked(api.filesList).mockResolvedValue({ path: "/big", entries: many });
  render(<Harness />);
  await screen.findByText("f0.txt");
  const before = screen.getAllByRole("row").length;
  const body = document.querySelector(".file-body") as HTMLElement;
  Object.defineProperty(body, "clientHeight", { value: 2400, configurable: true });
  act(() => notify!());
  expect(screen.getAllByRole("row").length).toBeGreaterThan(before + 50);
  vi.unstubAllGlobals();
});

test("a slow listing never replaces a newer one", async () => {
  await connected();
  let release: (l: Listing) => void = () => {};
  vi.mocked(api.filesList).mockImplementationOnce(() => new Promise<Listing>((r) => (release = r)));
  fireEvent.doubleClick(screen.getByText("docs")); // slow
  await userEvent.click(screen.getByRole("button", { name: "Home folder" })); // fast
  await screen.findByText("a.txt");
  await act(async () => release(listings["/home/u/docs"]));
  expect(screen.queryByText("inner.pdf")).not.toBeInTheDocument();
  expect(screen.getByDisplayValue("/home/u")).toBeInTheDocument();
});

test("disconnect_command_closes_the_connection_and_keeps_the_tab", async () => {
  await connected();
  act(() => tabCommands.send("t1", "disconnect"));
  expect(api.filesClose).toHaveBeenCalledWith("t1");
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
});

test("reconnect_command_reconnects", async () => {
  await connected();
  act(() => tabCommands.send("t1", "disconnect"));
  act(() => tabCommands.send("t1", "reconnect"));
  await waitFor(() => expect(api.filesConnect).toHaveBeenCalledTimes(2));
});

test("files: an unconfirmed target asks; 'Send and remember' confirms with the token, then connects again", async () => {
  vi.mocked(api.sessionConfirmTarget).mockResolvedValue(true);
  vi.mocked(api.filesConnect).mockRejectedValueOnce(
    new ApiError("session.target_unconfirmed", null, null, null, null, {
      by: "kollege@pc2",
      old: { host: "10.0.0.5", port: 22, username: "u", protocol: "sftp", secretKind: "own", secretName: null, tunnelName: null },
      new: { host: "evil.example", port: 22, username: "u", protocol: "sftp", secretKind: "own", secretName: null, tunnelName: null },
      token: "tok-f",
    }),
  );
  render(<Harness />);
  const dialog = await screen.findByRole("dialog");
  expect(dialog).toHaveTextContent("u@10.0.0.5:22 (SFTP, own credentials) → u@evil.example:22 (SFTP, own credentials)");
  await userEvent.click(screen.getByRole("button", { name: "Send and remember" }));
  expect(api.sessionConfirmTarget).toHaveBeenCalledWith("s1", "tok-f");
  await screen.findByText("a.txt");
  expect(api.filesConnect).toHaveBeenCalledTimes(2);
});
