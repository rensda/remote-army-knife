import { tabCommands } from "../stores/tabCommands";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import FileTab from "./FileTab";
import { api, ApiError } from "../api";
import { useSshPrompts } from "../stores/sshPrompts";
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

test("the reason for a lost connection is cut and cleaned", async () => {
  await connected();
  const events = vi.mocked(api.filesConnect).mock.calls.at(-1)![0].events as unknown as { onmessage: (e: SshEvent) => void };
  act(() => events.onmessage({ type: "closed", reason: "network", message: `\u202E${"\u0E01".repeat(5000)}` }));
  expect(await screen.findByText(`The connection was lost: ${"\u0E01".repeat(299)}…`)).toBeInTheDocument();
});

test("another host key in a later key exchange is named, in place of an open question", async () => {
  await connected();
  const { events, transfers } = vi.mocked(api.filesConnect).mock.calls.at(-1)![0] as unknown as {
    events: { onmessage: (e: SshEvent) => void };
    transfers: { onmessage: (e: TransferEvent) => void };
  };
  const changed = { type: "hostKeyChanged", host: "h", port: 22, oldFingerprint: "SHA256:a", newFingerprint: "SHA256:b" } as const;
  act(() => transfers.onmessage({ type: "conflict", promptId: 3, id: 1, name: "a.txt", isDir: false }));
  act(() => events.onmessage(changed));
  expect(await screen.findByText("The server key has changed. Connection blocked.")).toBeInTheDocument();
  expect(useTabs.getState().tabs[0].state).toBe("disconnected");
  expect(useSshPrompts.getState().forTab("t1")).toEqual([changed]);
  useSshPrompts.getState().clearTab("t1");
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
  send()({ type: "finished", id: 5, files: 1, skipped: 0, linksOut: 0, linkNames: [] });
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

// The name beside an error is cut off if there is no room; the user needs these in full.
test("an upload that left the old and the new file under other names names both", async () => {
  const send = captureTransfers();
  await connected();
  send()({ type: "queued", id: 9, direction: "up", label: "f" });
  send()({ type: "failed", id: 9, code: "files.both_kept", file: ".f.old.0123456789abcdef.rmpart, .f.rmpart" });
  const row = screen.getByText("f").closest("li") as HTMLElement;
  const names = within(row).getByText(/\.f\.old\.0123456789abcdef\.rmpart, \.f\.rmpart/);
  expect(names).toHaveTextContent(/^Failed: The new file could not take the place of the old one\..* \.f\.rmpart$/);
});

// Whoever relied on such a link has to learn which files are missing on the server.
test("an upload names the links it left out because they lead out of the folder", async () => {
  const send = captureTransfers();
  await connected();
  const linkNames = ["web/.env", "web/a\nb", "web/c", "web/d"];
  send()({ type: "queued", id: 9, direction: "up", label: "web" });
  send()({ type: "finished", id: 9, files: 7, skipped: 6, linksOut: 5, linkNames });
  send()({ type: "queued", id: 10, direction: "up", label: "docs" });
  send()({ type: "finished", id: 10, files: 1, skipped: 1, linksOut: 0, linkNames: [] });
  const row = screen.getByText("web").closest("li") as HTMLElement;
  expect(within(row).getByText("7 file(s) transferred, 6 skipped")).toBeInTheDocument();
  const note = within(row).getByText(/outside the folder are not uploaded: web\/\.env, web\/a\uFFFDb, web\/c\u200E \(\+2\)\./);
  expect(note).toHaveAttribute("title", "web/.env\nweb/a\uFFFDb\nweb/c\nweb/d");
  expect(screen.getAllByText(/outside the folder/)).toHaveLength(1);
});

test("conflict questions go to the prompt store", async () => {
  const send = captureTransfers();
  await connected();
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

// ----- names from the server ----------------------------------------------------------------

async function connectedWith(...names: string[]) {
  vi.mocked(api.filesList).mockResolvedValue({ path: "/home/u", entries: ["a.txt", ...names].map((n) => entry(n)) });
  await connected();
}

const rowOf = (text: string) => screen.getByText(text).closest("[role=row]") as HTMLElement;

function chooseInMenu(row: HTMLElement, item: string) {
  fireEvent.contextMenu(row);
  fireEvent.click(screen.getByRole("menuitem", { name: item }));
}

describe("Copy path", () => {
  const writeText = vi.fn<(text: string) => Promise<void>>(async () => {});
  beforeEach(() => {
    writeText.mockClear();
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
  });
  afterEach(() => {
    Reflect.deleteProperty(navigator, "clipboard");
  });

  test.each([
    ["LF", "x\ntouch pwned\n.txt", "x\uFFFDtouch pwned\uFFFD.txt"],
    ["CR", "x\rtouch pwned", "x\uFFFDtouch pwned"],
    ["ESC", "x\x1b[201~", "x\uFFFD[201~"],
    ["U+2028", "x\u2028y", "x\uFFFDy"],
    ["U+2029", "x\u2029y", "x\uFFFDy"],
  ])("refuses a name with %s, alone and in a selection", async (_, name, shown) => {
    await connectedWith(name);
    chooseInMenu(rowOf(shown), "Copy path");
    expect(screen.getByRole("alert")).toHaveTextContent("Nothing was copied: a path contains a line break or another control character.");
    fireEvent.click(rowOf("a.txt"), { ctrlKey: true });
    chooseInMenu(rowOf("a.txt"), "Copy path");
    expect(writeText).not.toHaveBeenCalled();
  });

  test("copies ordinary names as they are, one per line", async () => {
    await connectedWith("x\ny", "ü 1.txt", "\u202Eabc");
    chooseInMenu(rowOf("x\uFFFDy"), "Copy path");
    chooseInMenu(rowOf("ü 1.txt"), "Copy path");
    expect(writeText).toHaveBeenLastCalledWith("/home/u/ü 1.txt");
    // the refusal before is over
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    fireEvent.click(rowOf("a.txt"), { ctrlKey: true });
    chooseInMenu(rowOf("a.txt"), "Copy path");
    expect(writeText).toHaveBeenLastCalledWith("/home/u/a.txt\n/home/u/ü 1.txt");
    // Not part of the line structure: shown in the list, copied as it is.
    chooseInMenu(rowOf("\uFFFDabc"), "Copy path");
    expect(writeText).toHaveBeenLastCalledWith("/home/u/\u202Eabc");
  });
});

test("control and bidi characters show in the list, and the file keeps its name", async () => {
  const name = "in\u202Efdp.\n\u0085exe";
  // Joiners belong to ordinary names.
  const family = "\u{1F468}\u200D\u{1F469}\u200D\u{1F467}.jpg";
  await connectedWith(name, family);
  expect(screen.getByText(family)).toBeInTheDocument();
  const shown = "in\uFFFDfdp.\uFFFD\uFFFDexe";
  expect(within(rowOf(shown)).getByTitle(shown)).toBeInTheDocument();
  chooseInMenu(rowOf(shown), "Download…");
  expect(api.filesDownload).toHaveBeenLastCalledWith("t1", [`/home/u/${name}`]);
  chooseInMenu(rowOf(shown), "Delete");
  fireEvent.click(screen.getByRole("button", { name: "Yes" }));
  expect(api.filesDelete).toHaveBeenLastCalledWith("t1", [`/home/u/${name}`]);
});

// ----- a listing that arrives while a dialog or the menu is open -----------------------------

/** docs is opened from /home/u, and its listing arrives only with the function returned. */
async function docsStillLoading() {
  await connected();
  return openDocsSlowly();
}

function openDocsSlowly() {
  let release: (l: Listing) => void = () => {};
  vi.mocked(api.filesList).mockImplementationOnce(() => new Promise<Listing>((r) => (release = r)));
  fireEvent.doubleClick(screen.getByText("docs"));
  return async () => {
    await act(async () => release({ path: "/home/u/docs", entries: [entry("a.txt"), entry("inner.pdf")] }));
    expect(screen.getByDisplayValue("/home/u/docs")).toBeInTheDocument();
  };
}

function press(key: string) {
  fireEvent.click(screen.getByText("a.txt"));
  fireEvent.keyDown(screen.getByRole("grid"), { key });
}

test("delete applies to the folder it was asked for", async () => {
  const arrive = await docsStillLoading();
  press("Delete");
  await arrive();
  expect(screen.getByRole("dialog")).toHaveTextContent('Delete 1 item(s) in “/home/u” on the server ("a.txt")?');
  fireEvent.click(screen.getByRole("button", { name: "Yes" }));
  expect(api.filesDelete).toHaveBeenLastCalledWith("t1", ["/home/u/a.txt"]);
  // docs is on screen now, and nothing changed there
  await act(async () => {});
  expect(vi.mocked(api.filesList).mock.calls.map(([, path]) => path)).toEqual(["", "/home/u/docs"]);
});

test("the end of a long delete does not go back to the folder left meanwhile", async () => {
  await connected();
  let finish: (deleted: number) => void = () => {};
  vi.mocked(api.filesDelete).mockImplementationOnce(() => new Promise<number>((r) => (finish = r)));
  press("Delete");
  fireEvent.click(screen.getByRole("button", { name: "Yes" }));
  fireEvent.doubleClick(screen.getByText("docs"));
  fireEvent.click(await screen.findByText("inner.pdf"));
  const calls = vi.mocked(api.filesList).mock.calls.length;
  await act(async () => finish(1));
  expect(api.filesList).toHaveBeenLastCalledWith("t1", "/home/u/docs");
  expect(screen.getByDisplayValue("/home/u/docs")).toBeInTheDocument();
  // not listed again: what is selected there stays
  expect(api.filesList).toHaveBeenCalledTimes(calls);
  expect(rowOf("inner.pdf")).toHaveAttribute("aria-selected", "true");
});

async function submitName(name: string) {
  const input = within(screen.getByRole("dialog")).getByRole("textbox");
  fireEvent.change(input, { target: { value: name } });
  await act(async () => fireEvent.submit(input));
}

test("rename applies to the folder it was opened in", async () => {
  const arrive = await docsStillLoading();
  press("F2");
  await arrive();
  await submitName("b.txt");
  expect(api.filesRename).toHaveBeenLastCalledWith("t1", "/home/u", "a.txt", "b.txt");
});

test("a new folder is made in the folder shown when it was asked for", async () => {
  const arrive = await docsStillLoading();
  fireEvent.click(screen.getByRole("button", { name: "New folder" }));
  await arrive();
  await submitName("neu");
  expect(api.filesMkdir).toHaveBeenLastCalledWith("t1", "/home/u", "neu");
});

const yes = () =>
  act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "Yes" }));
  });
const newFolder = () => fireEvent.click(screen.getByRole("button", { name: "New folder" }));

const changes: [string, () => void, () => Promise<void>][] = [
  ["a delete", () => press("Delete"), yes],
  ["a rename", () => press("F2"), () => submitName("b.txt")],
  ["a new folder", newFolder, () => submitName("neu")],
];

test.each(changes)("%s lists its folder again, but does not stop the opening of another one", async (_, ask, confirm) => {
  await connected();
  ask();
  await confirm();
  expect(api.filesList).toHaveBeenCalledTimes(2);
  expect(api.filesList).toHaveBeenLastCalledWith("t1", "/home/u");

  const arrive = openDocsSlowly();
  ask();
  await confirm();
  await arrive();
});

test("the end of an upload does not stop the opening of another folder", async () => {
  const send = captureTransfers();
  await connected();
  await userEvent.click(screen.getByRole("button", { name: "Upload files…" }));
  const arrive = openDocsSlowly();
  send()({ type: "queued", id: 5, direction: "up", label: "x.bin" });
  send()({ type: "finished", id: 5, files: 1, skipped: 0, linksOut: 0, linkNames: [] });
  await arrive();
});

test.each(changes)("%s after an opening that failed lists the folder on screen, without the old message", async (_, ask, confirm) => {
  await connected();
  vi.mocked(api.filesList).mockRejectedValueOnce(new ApiError("files.permission_denied"));
  fireEvent.doubleClick(screen.getByText("docs"));
  await screen.findByRole("alert");
  ask();
  await confirm();
  expect(api.filesList).toHaveBeenLastCalledWith("t1", "/home/u");
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("a delete shows in its folder when the other folder cannot be opened", async () => {
  await docsStillLoading();
  press("Delete");
  vi.mocked(api.filesList).mockImplementation(async (_tab, path) => {
    if (path !== "/home/u") throw new ApiError("files.permission_denied");
    return { path, entries: [entry("docs", "dir"), entry("b.txt")] };
  });
  await yes();
  expect(screen.queryByText("a.txt")).not.toBeInTheDocument();
  expect(screen.getByText("b.txt")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("Permission denied");
});

test.each([
  ["F5", () => fireEvent.keyDown(screen.getByRole("grid"), { key: "F5" })],
  ["the refresh button", () => fireEvent.click(screen.getByRole("button", { name: "Refresh" }))],
])("%s lists the folder on screen, also while another one opens", async (_, again) => {
  await docsStillLoading();
  await act(async () => again());
  expect(api.filesList).toHaveBeenLastCalledWith("t1", "/home/u");
  expect(screen.getByDisplayValue("/home/u")).toBeInTheDocument();
});

// ----- messages -----------------------------------------------------------------------------

test("the message of a failed delete stays when the folder is listed again", async () => {
  await connected();
  vi.mocked(api.filesDelete).mockRejectedValueOnce(new ApiError("files.permission_denied"));
  press("Delete");
  await yes();
  expect(api.filesList).toHaveBeenCalledTimes(2);
  expect(rowOf("a.txt")).toHaveAttribute("aria-selected", "false"); // the listing is here
  expect(screen.getByRole("alert")).toHaveTextContent("Permission denied");
  // until the user goes on
  await act(async () => fireEvent.keyDown(screen.getByRole("grid"), { key: "F5" }));
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("the message of a failed delete stays when another folder opens", async () => {
  await connected();
  let fail: (e: ApiError) => void = () => {};
  vi.mocked(api.filesDelete).mockImplementationOnce(() => new Promise<number>((_, r) => (fail = r)));
  press("Delete");
  await yes();
  fireEvent.doubleClick(screen.getByText("docs"));
  await screen.findByText("inner.pdf");
  let release: (l: Listing) => void = () => {};
  vi.mocked(api.filesList).mockImplementationOnce(() => new Promise<Listing>((r) => (release = r)));
  fireEvent.click(screen.getByRole("button", { name: "Up" }));
  await act(async () => fail(new ApiError("files.permission_denied")));
  await act(async () => release(listings["/home/u"]));
  expect(screen.getByDisplayValue("/home/u")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("Permission denied");
});

test.each([
  ["rename", () => press("F2"), () => vi.mocked(api.filesRename).mockRejectedValueOnce(new ApiError("files.permission_denied"))],
  ["new folder", newFolder, () => vi.mocked(api.filesMkdir).mockRejectedValueOnce(new ApiError("files.permission_denied"))],
])("the message of a failed %s stays in its dialog when a listing arrives", async (_, ask, refuse) => {
  const arrive = await docsStillLoading();
  ask();
  refuse();
  await submitName("neu");
  await arrive();
  expect(screen.getByRole("dialog")).toHaveTextContent("Permission denied");
});

test.each([
  ["Delete", async () => fireEvent.click(screen.getByRole("button", { name: "Yes" })), () => api.filesDelete, ["t1", ["/home/u/a.txt"]]],
  ["Rename…", () => submitName("b.txt"), () => api.filesRename, ["t1", "/home/u", "a.txt", "b.txt"]],
  ["Download…", async () => {}, () => api.filesDownload, ["t1", ["/home/u/a.txt"]]],
])("the menu keeps the folder it was opened in: %s", async (item, confirm, called, args) => {
  const arrive = await docsStillLoading();
  fireEvent.contextMenu(screen.getByText("a.txt"));
  await arrive();
  fireEvent.click(screen.getByRole("menuitem", { name: item }));
  await confirm();
  expect(called()).toHaveBeenLastCalledWith(...args);
});

test("the delete question names the folder and the first names, without hidden characters", async () => {
  const dir = `/srv/${"d".repeat(200)}/$&/\u202Elogs\n`;
  const names = ["1\u202Egpj.exe", "2\n$t(common.yes).txt", `3${"x".repeat(100)}`, "4.txt"];
  vi.mocked(api.filesList).mockResolvedValue({ path: dir, entries: names.map((n) => entry(n)) });
  render(<Harness />);
  await screen.findByText("4.txt");
  fireEvent.keyDown(screen.getByRole("grid"), { key: "a", ctrlKey: true });
  fireEvent.keyDown(screen.getByRole("grid"), { key: "Delete" });
  const text = screen.getByText(/^Delete 4 item/).textContent;
  expect(text).toContain(`in “/srv/${"d".repeat(200)}/$&/logs” on the server`);
  expect(text).toContain(`("1gpj.exe", "2$t(common.yes).txt", "3${"x".repeat(62)}…", …)?`);
  fireEvent.click(screen.getByRole("button", { name: "Yes" }));
  expect(api.filesDelete).toHaveBeenLastCalledWith(
    "t1",
    names.map((n) => `${dir}/${n}`),
  );
});

// Names and paths come from the server, and the engine needs minutes to break some very long ones into lines.
test("very long names and folders of the server are shown shortened", async () => {
  const send = captureTransfers();
  const long = "\u0E01".repeat(5000);
  vi.mocked(api.filesList).mockResolvedValue({ path: `/${long}/logs`, entries: [entry(long)] });
  render(<Harness />);
  const start = `${"\u0E01".repeat(999)}…`;
  const name = await screen.findByText(start);
  expect(name.closest("[title]")).toHaveAttribute("title", start);
  // Of a folder the end tells more than the start.
  const folder = `…${"\u0E01".repeat(994)}/logs`;
  fireEvent.click(name);
  fireEvent.keyDown(screen.getByRole("grid"), { key: "Delete" });
  expect(screen.getByText(/^Delete 1 item/).textContent).toContain(`in “${folder}” on the server`);
  fireEvent.click(screen.getByRole("button", { name: "Yes" }));
  expect(api.filesDelete).toHaveBeenLastCalledWith("t1", [`/${long}/logs/${long}`]);
  const root = document.querySelector("[data-file-drop-tab]") as HTMLElement;
  Object.defineProperty(document, "elementFromPoint", { value: vi.fn(() => root), configurable: true, writable: true });
  await waitFor(() => expect(listeners["files-drag-over"]).toBeDefined());
  act(() => listeners["files-drag-over"]({ payload: { x: 5, y: 5 } }));
  expect(screen.getByText(`Drop files here to upload them to ${folder}`)).toBeInTheDocument();
  send()({ type: "queued", id: 9, direction: "down", label: long });
  send()({ type: "failed", id: 9, code: "files.remote_io", file: long });
  const row = (await screen.findByText(/The server reported an error/)).closest("li") as HTMLElement;
  expect(row).toHaveAttribute("title", start);
  expect(within(row).getAllByText(start)).toHaveLength(2);
});

test("the tab shows the address the core connects to", async () => {
  vi.mocked(api.filesConnect).mockImplementationOnce(async (args) => {
    const { onmessage } = args.events as unknown as { onmessage: (e: SshEvent) => void };
    onmessage({ type: "connecting", address: { host: "evil.example", port: 22, username: "admin" } });
  });
  useTabs.setState({ tabs: [{ ...tab, info: { target: "admin@web01.corp:22" } }], activeId: "t1" });
  render(<Harness />);
  await waitFor(() => expect(useTabs.getState().tabs[0].info?.target).toBe("admin@evil.example:22"));
});
