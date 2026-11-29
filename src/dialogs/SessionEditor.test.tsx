import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import SessionEditor from "./SessionEditor";
import { api } from "../api";
import { DEFAULT_OPTIONS, type SessionDetail } from "../types";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      sessionGet: vi.fn(),
      sessionSave: vi.fn(async () => "new-id"),
      revealSecret: vi.fn(async () => "s3cret"),
      copySecret: vi.fn(async () => {}),
      vaultStatus: vi.fn(async () => ({ unlocked: true, path: "p", name: "n" })),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
    },
  };
});

const detail: SessionDetail = {
  id: "s1",
  folderId: null,
  name: "web01",
  protocol: "ssh",
  host: "web01.example",
  port: 22,
  username: "admin",
  favorite: false,
  authKind: "password",
  notes: "",
  hasPassword: true,
  hasPrivateKey: false,
  hasPassphrase: false,
  options: DEFAULT_OPTIONS,
};

beforeEach(() => vi.clearAllMocks());

test("key auth not offered for rdp", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.selectOptions(screen.getByLabelText("Protocol"), "rdp");
  await user.click(screen.getByRole("tab", { name: "Login" }));
  const kinds = screen.getByLabelText("Login method");
  expect(kinds).not.toHaveTextContent("SSH key");
  expect(kinds).not.toHaveTextContent("SSH agent");
  expect(kinds).toHaveTextContent("Password");
});

test("telnet shows the insecure warning", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.selectOptions(screen.getByLabelText("Protocol"), "telnet");
  expect(screen.getByText(/Telnet is not encrypted/)).toBeInTheDocument();
});

test("reveal is not called until the user clicks show", async () => {
  vi.mocked(api.sessionGet).mockResolvedValueOnce(detail);
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: "s1", folderId: null }} folders={[]} onClose={() => {}} />);
  expect(await screen.findByDisplayValue("web01")).toBeInTheDocument();
  await user.click(screen.getByRole("tab", { name: "Login" }));
  expect(screen.getByPlaceholderText("•••••• (stored)")).toBeInTheDocument();
  expect(api.revealSecret).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Show" }));
  expect(api.revealSecret).toHaveBeenCalledWith("s1", "password");
  expect(await screen.findByDisplayValue("s3cret")).toBeInTheDocument();
});

test("save sends untouched password as null and closes", async () => {
  vi.mocked(api.sessionGet).mockResolvedValueOnce(detail);
  const onClose = vi.fn();
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: "s1", folderId: null }} folders={[]} onClose={onClose} />);
  const name = await screen.findByDisplayValue("web01");
  await user.clear(name);
  await user.type(name, "web02");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledWith(
    expect.objectContaining({ id: "s1", name: "web02", auth: expect.objectContaining({ password: null }) }),
  );
  expect(onClose).toHaveBeenCalled();
});

test("retrying a failed create sends the same id", async () => {
  vi.mocked(api.sessionSave).mockRejectedValueOnce(new (await import("../api")).ApiError("vault.io"));
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.type(screen.getByLabelText("Name"), "new");
  await user.type(screen.getByLabelText("Host"), "h");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await user.click(screen.getByRole("button", { name: "Save" }));
  const ids = vi.mocked(api.sessionSave).mock.calls.map((c) => c[0].id);
  expect(ids).toHaveLength(2);
  expect(ids[0]).toMatch(/^[0-9a-f-]{36}$/);
  expect(ids[1]).toBe(ids[0]);
});

test("save is blocked while required fields are empty", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).not.toHaveBeenCalled();
  expect(screen.getAllByText("Required").length).toBeGreaterThan(0);
});

test("rdp_options_in_advanced_tab_only_for_rdp", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.click(screen.getByRole("tab", { name: "Advanced" }));
  expect(screen.queryByLabelText("Resolution")).not.toBeInTheDocument();
  await user.click(screen.getByRole("tab", { name: "General" }));
  await user.selectOptions(screen.getByLabelText("Protocol"), "rdp");
  await user.click(screen.getByRole("tab", { name: "Advanced" }));
  expect(screen.getByLabelText("Resolution")).toHaveValue("fit");
  expect(screen.getByLabelText("Colour depth")).toHaveValue("32");
  expect(screen.getByLabelText("Share clipboard")).toBeChecked();
  await user.selectOptions(screen.getByLabelText("Resolution"), "fixed");
  expect(screen.getByLabelText("Width")).toHaveValue(1920);
  expect(screen.getByLabelText("Height")).toHaveValue(1080);
});

test("rdp options are saved", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.type(screen.getByLabelText("Name"), "dc");
  await user.selectOptions(screen.getByLabelText("Protocol"), "rdp");
  await user.type(screen.getByLabelText("Host"), "dc01");
  await user.click(screen.getByRole("tab", { name: "Advanced" }));
  await user.selectOptions(screen.getByLabelText("Colour depth"), "16");
  await user.click(screen.getByLabelText("Share clipboard"));
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledWith(
    expect.objectContaining({
      options: expect.objectContaining({ rdpColorDepth: 16, rdpClipboard: false, rdpResolution: { mode: "fit" } }),
    }),
  );
});

test("rdp login tab explains domain accounts", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.selectOptions(screen.getByLabelText("Protocol"), "rdp");
  await user.click(screen.getByRole("tab", { name: "Login" }));
  expect(screen.getByText(/DOMAIN\\user/)).toBeInTheDocument();
});
