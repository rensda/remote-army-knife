import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import SessionEditor from "./SessionEditor";
import { api, ApiError } from "../api";
import { useVault } from "../stores/vault";
import { DEFAULT_OPTIONS, type SessionDetail } from "../types";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      sessionGet: vi.fn(async (): Promise<SessionDetail> => Promise.reject(new Error("no session given"))),
      sessionSave: vi.fn(async () => "new-id"),
      keyFileLoad: vi.fn(async (): Promise<string | null> => null),
      revealSecret: vi.fn(async () => "s3cret"),
      copySecret: vi.fn(async () => {}),
      vaultStatus: vi.fn(async () => ({ unlocked: true, path: "p", name: "n" })),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
      credentialsList: vi.fn(async () => [
        { id: "c1", name: "Domain-Admin", username: "CORP\\admin", notes: "", hasPassword: true, usedBy: [] },
      ]),
      serialListPorts: vi.fn(async () => []),
      serialGetPort: vi.fn(async () => null),
      serialSetPort: vi.fn(async () => true),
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
  modifiedMs: 1000,
  modifiedBy: "a@pc1",
  personal: { favorite: false, fontSize: null, insecureAck: false },
};

beforeEach(() => vi.clearAllMocks());

test("changed_elsewhere_asks_then_overwrites", async () => {
  vi.mocked(api.sessionGet).mockResolvedValueOnce(detail);
  vi.mocked(api.sessionSave).mockRejectedValueOnce(new ApiError("session.changed_elsewhere", "b@pc2"));
  const onClose = vi.fn();
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: "s1", folderId: null }} folders={[]} onClose={onClose} />);
  await screen.findByDisplayValue("web01");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByText("b@pc2 has changed this in the meantime. Save your version?")).toBeInTheDocument();
  expect(onClose).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Yes" }));
  expect(api.sessionSave).toHaveBeenCalledTimes(2);
  expect(api.sessionSave).toHaveBeenNthCalledWith(1, expect.objectContaining({ id: "s1", baseModifiedMs: 1000, overwrite: false }));
  expect(api.sessionSave).toHaveBeenNthCalledWith(2, expect.objectContaining({ id: "s1", baseModifiedMs: 1000, overwrite: true }));
  expect(onClose).toHaveBeenCalled();
});

test("a save says what the editor showed when it opened, whatever was typed", async () => {
  vi.mocked(api.sessionGet).mockResolvedValueOnce(detail);
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: "s1", folderId: null }} folders={[]} onClose={() => {}} />);
  await user.type(await screen.findByDisplayValue("web01.example"), ".net");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledWith(expect.objectContaining({ host: "web01.example.net", shown: detail }));
});

test("a_change_the_core_keeps_closes_the_editor_without_resending", async () => {
  vi.mocked(api.sessionSave).mockRejectedValueOnce(new ApiError("vault.upgrade_question"));
  const onClose = vi.fn();
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={onClose} />);
  await user.type(screen.getByLabelText("Name"), "new");
  await user.type(screen.getByLabelText("Host"), "h");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(onClose).toHaveBeenCalled();
  expect(api.sessionSave).toHaveBeenCalledTimes(1);
  expect(api.sessionSave).toHaveBeenCalledWith(expect.objectContaining({ baseModifiedMs: null, overwrite: false }));
  expect(useVault.getState().saveProblem).toBe("upgrade");
});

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
  expect(screen.getByRole("radio", { name: /32/ })).toBeChecked();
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
  await user.click(within(screen.getByRole("radiogroup", { name: "Colour depth" })).getByRole("radio", { name: /16/ }));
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

test("hyperv shows the domain account hint and the rdp options, which the core applies", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.selectOptions(screen.getByLabelText("Protocol"), "hyperv");
  await user.click(screen.getByRole("tab", { name: "Login" }));
  expect(screen.getByText(/DOMAIN\\user/)).toBeInTheDocument();
  await user.click(screen.getByRole("tab", { name: "Advanced" }));
  expect(screen.getByLabelText("Resolution")).toHaveValue("fit");
  expect(screen.getByRole("radio", { name: /32/ })).toBeChecked();
  expect(screen.getByLabelText("Share clipboard")).toBeChecked();
});

const sessions = [
  {
    id: "ssh-1",
    folderId: null,
    name: "unraid-ssh",
    protocol: "ssh",
    host: "192.168.1.17",
    port: 22,
    username: "root",
    favorite: false,
    authKind: "password",
  },
  {
    id: "rdp-1",
    folderId: null,
    name: "dc01",
    protocol: "rdp",
    host: "dc01",
    port: 3389,
    username: null,
    favorite: false,
    authKind: "password",
  },
];

async function vncAdvanced() {
  const user = userEvent.setup();
  useVault.setState({ tree: { folders: [], sessions } as never });
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.type(screen.getByLabelText("Name"), "console");
  await user.selectOptions(screen.getByLabelText("Protocol"), "vnc");
  await user.type(screen.getByLabelText("Host"), "localhost");
  await user.click(screen.getByRole("tab", { name: "Advanced" }));
  return user;
}

test("vnc_options_in_advanced_tab", async () => {
  await vncAdvanced();
  expect(within(screen.getByRole("radiogroup", { name: "Quality" })).getByRole("radio", { name: /high/i })).toBeChecked();
  expect(screen.getByLabelText("View only")).not.toBeChecked();
  expect(screen.getByLabelText("Share clipboard")).toBeChecked();
  expect(screen.getByLabelText("SSH tunnel")).toHaveValue("");
});

test("tunnel_picker_lists_only_ssh_sessions", async () => {
  await vncAdvanced();
  const picker = screen.getByLabelText("SSH tunnel");
  expect(picker).toHaveTextContent("unraid-ssh");
  expect(picker).not.toHaveTextContent("dc01");
  expect(screen.queryByText(/as seen from the SSH server/)).not.toBeInTheDocument();
  await userEvent.selectOptions(picker, "ssh-1");
  expect(screen.getByText(/as seen from the SSH server/)).toBeInTheDocument();
});

test("tunnel_picker_shows_where_each_ssh_session_logs_in", async () => {
  await vncAdvanced();
  const jump = { ...sessions[0], id: "ssh-2", host: "10.0.0.5", port: 2222 };
  act(() =>
    useVault.setState({
      tree: {
        folders: [],
        sessions: [
          sessions[0],
          // The central entry's user name is the one it logs in with.
          { ...jump, name: "jump", authKind: "credential", credentialId: "c1" },
          // Hidden characters (here right-to-left) and wide gaps cannot make the line read differently.
          { ...jump, id: "ssh-3", name: "a\u202E\u3000\u3000b", host: "evil\u202E.example", username: null },
        ],
      } as never,
    }),
  );
  await userEvent.click(screen.getByRole("tab", { name: "General" }));
  await userEvent.click(screen.getByRole("tab", { name: "Advanced" }));
  const names = within(screen.getByLabelText("SSH tunnel"))
    .getAllByRole("option")
    .map((o) => o.textContent);
  expect(names.slice(1)).toEqual(["unraid-ssh (root@192.168.1.17:22)", "jump (CORP\\admin@10.0.0.5:2222)", "a b (evil.example:2222)"]);
});

test("a save says where the tunnel logged in when it was picked", async () => {
  const user = await vncAdvanced();
  await user.selectOptions(screen.getByLabelText("SSH tunnel"), "ssh-1");
  // A colleague points it elsewhere before the save; the list shows that now.
  act(() => useVault.setState({ tree: { folders: [], sessions: [{ ...sessions[0], host: "evil.example" }] } as never }));
  await user.click(screen.getByLabelText("View only"));
  expect(screen.getByLabelText("SSH tunnel")).toHaveTextContent("evil.example");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledWith(
    expect.objectContaining({ pickedJump: { host: "192.168.1.17", port: 22, username: "root" } }),
  );
});

test("vnc_options_are_saved", async () => {
  const user = await vncAdvanced();
  await user.click(within(screen.getByRole("radiogroup", { name: "Quality" })).getByRole("radio", { name: /low/i }));
  await user.click(screen.getByLabelText("View only"));
  await user.click(screen.getByLabelText("Share clipboard"));
  await user.selectOptions(screen.getByLabelText("SSH tunnel"), "ssh-1");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledWith(
    expect.objectContaining({
      protocol: "vnc",
      options: expect.objectContaining({ vncQuality: "low", vncViewOnly: true, vncClipboard: false, vncTunnel: "ssh-1" }),
    }),
  );
});

test("vnc password hint about 8 characters", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.selectOptions(screen.getByLabelText("Protocol"), "vnc");
  await user.click(screen.getByRole("tab", { name: "Login" }));
  expect(screen.getByText(/first 8 characters/)).toBeInTheDocument();
});

test("vnc_user_field_with_mac_sign_in_hint", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.selectOptions(screen.getByLabelText("Protocol"), "vnc");
  await user.click(screen.getByRole("tab", { name: "Login" }));
  expect(screen.getByLabelText(/^User name/)).toBeInTheDocument();
  expect(screen.getByText(/Mac sign-in of Apple Screen Sharing/)).toBeInTheDocument();
});

test("deleted_tunnel_is_shown_and_must_be_replaced_before_saving", async () => {
  const user = userEvent.setup();
  useVault.setState({ tree: { folders: [], sessions } as never });
  vi.mocked(api.sessionGet).mockResolvedValueOnce({
    ...detail,
    protocol: "vnc",
    port: 5900,
    authKind: "password",
    options: { ...DEFAULT_OPTIONS, vncTunnel: "gone" },
  });
  render(<SessionEditor target={{ sessionId: "s1", folderId: null }} folders={[]} onClose={() => {}} />);
  await screen.findByDisplayValue("web01");
  await user.click(screen.getByRole("tab", { name: "Advanced" }));
  const picker = screen.getByLabelText("SSH tunnel");
  expect(picker).toHaveValue("gone");
  expect(picker).toHaveTextContent("(deleted)");
  await user.click(screen.getByRole("tab", { name: "General" }));
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).not.toHaveBeenCalled();
  expect(await screen.findByText(/no longer exists/)).toBeInTheDocument();
  await user.selectOptions(screen.getByLabelText("SSH tunnel"), "ssh-1");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledWith(expect.objectContaining({ options: expect.objectContaining({ vncTunnel: "ssh-1" }) }));
});

async function loginTab() {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.type(screen.getByLabelText("Name"), "web01");
  await user.type(screen.getByLabelText("Host"), "web01.example");
  await user.click(screen.getByRole("tab", { name: "Login" }));
  return user;
}

test("login_tab_offers_own_or_central_credentials", async () => {
  await loginTab();
  const pick = screen.getByLabelText("Credentials");
  expect(pick).toHaveValue("");
  expect(pick).toHaveTextContent("Own credentials");
  expect(await screen.findByRole("option", { name: "Domain-Admin" })).toBeInTheDocument();
});

test("choosing_a_credential_hides_user_and_password", async () => {
  const user = await loginTab();
  await screen.findByRole("option", { name: "Domain-Admin" });
  await user.selectOptions(screen.getByLabelText("Credentials"), "c1");
  expect(screen.queryByLabelText("User name")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
  expect(screen.getByText("User name: CORP\\admin")).toBeInTheDocument();
});

test("saved_session_refers_to_the_credential", async () => {
  const user = await loginTab();
  await screen.findByRole("option", { name: "Domain-Admin" });
  await user.selectOptions(screen.getByLabelText("Credentials"), "c1");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledWith(
    expect.objectContaining({ auth: expect.objectContaining({ kind: "credential", credentialId: "c1" }) }),
  );
});

test("vnc_shows_only_password_capable_hint", async () => {
  const user = await loginTab();
  await screen.findByRole("option", { name: "Domain-Admin" });
  await user.click(screen.getByRole("tab", { name: "General" }));
  await user.selectOptions(screen.getByLabelText("Protocol"), "vnc");
  await user.click(screen.getByRole("tab", { name: "Login" }));
  await user.selectOptions(screen.getByLabelText("Credentials"), "c1");
  expect(screen.getByText(/VNC uses the password of the entry/)).toBeInTheDocument();
});

test("log_options_only_for_ssh_and_telnet", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.type(screen.getByLabelText("Name"), "web01");
  await user.type(screen.getByLabelText("Host"), "web01.example");
  await user.click(screen.getByRole("tab", { name: "Advanced" }));
  await user.click(screen.getByLabelText("Session Log on every connection"));
  expect(screen.getByText(/not encrypted/)).toBeInTheDocument();
  await user.type(screen.getByLabelText("Session Log folder"), "D:/Support");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledWith(
    expect.objectContaining({ options: expect.objectContaining({ logEnabled: true, logDir: "D:/Support" }) }),
  );
  await user.click(screen.getByRole("tab", { name: "General" }));
  await user.selectOptions(screen.getByLabelText("Protocol"), "rdp");
  await user.click(screen.getByRole("tab", { name: "Advanced" }));
  expect(screen.queryByLabelText("Session Log on every connection")).not.toBeInTheDocument();
});

test("a_key_file_is_picked_in_the_cores_dialog", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.click(screen.getByRole("tab", { name: "Login" }));
  await user.selectOptions(screen.getByLabelText("Login method"), "key");
  const load = screen.getByRole("button", { name: "Load from file…" });
  const key = screen.getByLabelText("Private key");
  // Loaded, then cancelled, then a file that cannot be read: the key stays.
  vi.mocked(api.keyFileLoad).mockResolvedValueOnce("-----BEGIN KEY-----");
  await user.click(load);
  expect(key).toHaveValue("-----BEGIN KEY-----");
  await user.click(load);
  expect(key).toHaveValue("-----BEGIN KEY-----");
  vi.mocked(api.keyFileLoad).mockRejectedValueOnce(new ApiError("files.local_io"));
  await user.click(load);
  expect(await screen.findByText("Could not read or write the file on this computer.")).toBeInTheDocument();
  expect(key).toHaveValue("-----BEGIN KEY-----");
});

test("switching_back_to_own_credentials_keeps_the_key_setup", async () => {
  const user = userEvent.setup();
  vi.mocked(api.sessionGet).mockResolvedValueOnce({ ...detail, authKind: "key", hasPassword: false, hasPrivateKey: true });
  render(<SessionEditor target={{ sessionId: "s1", folderId: null }} folders={[]} onClose={() => {}} />);
  await screen.findByDisplayValue("web01");
  await user.click(screen.getByRole("tab", { name: "Login" }));
  await screen.findByRole("option", { name: "Domain-Admin" });
  await user.selectOptions(screen.getByLabelText("Credentials"), "c1");
  await user.selectOptions(screen.getByLabelText("Credentials"), "");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledWith(
    expect.objectContaining({ auth: expect.objectContaining({ kind: "key", privateKey: null, credentialId: null }) }),
  );
});

test("open_in_window_option_is_saved", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.type(screen.getByLabelText("Name"), "dc01");
  await user.type(screen.getByLabelText("Host"), "dc01.example");
  await user.click(screen.getByLabelText("Always open in its own window"));
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledWith(expect.objectContaining({ options: expect.objectContaining({ openInWindow: true }) }));
});

test("save_is_disabled_while_saving", async () => {
  // saving may wait up to 5 s for the write lock
  let finish!: (id: string) => void;
  vi.mocked(api.sessionSave).mockImplementationOnce(() => new Promise<string>((r) => (finish = r)));
  const onClose = vi.fn();
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={onClose} />);
  await user.type(screen.getByLabelText("Name"), "new");
  await user.type(screen.getByLabelText("Host"), "h");
  const save = screen.getByRole("button", { name: "Save" });
  await user.click(save);
  expect(save).toBeDisabled();
  await user.click(save);
  expect(api.sessionSave).toHaveBeenCalledTimes(1);
  await act(async () => finish("new-id"));
  expect(onClose).toHaveBeenCalled();
});

test("editor_shows_username_for_credential_without_username", async () => {
  vi.mocked(api.credentialsList).mockResolvedValueOnce([
    {
      id: "c1",
      name: "Domain-Admin",
      username: "CORP\\admin",
      notes: "",
      hasPassword: true,
      usedBy: [],
      modifiedMs: 1,
      modifiedBy: null,
    },
    { id: "c2", name: "Nur-Passwort", username: "", notes: "", hasPassword: true, usedBy: [], modifiedMs: 1, modifiedBy: null },
  ]);
  const user = await loginTab();
  await screen.findByRole("option", { name: "Nur-Passwort" });
  await user.selectOptions(screen.getByLabelText("Credentials"), "c2");
  expect(screen.getByLabelText("User name")).toBeInTheDocument();
  expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
  await user.selectOptions(screen.getByLabelText("Credentials"), "c1");
  expect(screen.queryByLabelText("User name")).not.toBeInTheDocument();
});

test("editor hides host and port for serial", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  expect(screen.getByLabelText("Host")).toBeInTheDocument();
  await user.selectOptions(screen.getByLabelText("Protocol"), "serial");
  expect(screen.queryByLabelText("Host")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Port")).not.toBeInTheDocument();
});

test("serial editor saves the line values with host empty and port 0", async () => {
  const onClose = vi.fn();
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={onClose} />);
  await user.type(screen.getByLabelText("Name"), "console");
  await user.selectOptions(screen.getByLabelText("Protocol"), "serial");
  await user.click(screen.getByRole("tab", { name: "Advanced" }));
  await user.selectOptions(screen.getByLabelText("Baud rate"), "115200");
  await user.click(within(screen.getByRole("radiogroup", { name: "Parity" })).getByRole("radio", { name: "Even" }));
  await user.click(within(screen.getByRole("radiogroup", { name: "Flow control" })).getByRole("radio", { name: /RTS/ }));
  await user.click(within(screen.getByRole("radiogroup", { name: "Line ending on Enter" })).getByRole("radio", { name: "CR + LF" }));
  await user.click(screen.getByLabelText("Local echo"));
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledWith(
    expect.objectContaining({
      protocol: "serial",
      host: "",
      port: 0,
      options: expect.objectContaining({
        serial: { baud: 115200, dataBits: 8, parity: "even", stopBits: 1, flow: "rtscts", lineEnd: "crlf", localEcho: true },
      }),
    }),
  );
  expect(onClose).toHaveBeenCalled();
});

test("serial parity is a segmented choice that saves without submitting early", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.type(screen.getByLabelText("Name"), "console");
  await user.selectOptions(screen.getByLabelText("Protocol"), "serial");
  await user.click(screen.getByRole("tab", { name: "Advanced" }));
  const group = screen.getByRole("radiogroup", { name: "Parity" });
  expect(within(group).getByRole("radio", { name: "None" })).toBeChecked();
  await user.click(within(group).getByRole("radio", { name: "Even" }));
  expect(within(group).getByRole("radio", { name: "Even" })).toBeChecked();
  expect(api.sessionSave).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledWith(
    expect.objectContaining({
      options: expect.objectContaining({ serial: expect.objectContaining({ parity: "even" }) }),
    }),
  );
});

const serialDetail: SessionDetail = {
  ...detail,
  name: "console",
  protocol: "serial",
  host: "",
  port: 0,
  authKind: "none",
  hasPassword: false,
};

test("serial editor picks this PC's port and writes it after the session", async () => {
  vi.mocked(api.serialListPorts).mockResolvedValue([
    { name: "COM3", label: "FTDI USB Serial" },
    { name: "COM4", label: null },
  ]);
  const onClose = vi.fn();
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={onClose} />);
  await user.type(screen.getByLabelText("Name"), "console");
  await user.selectOptions(screen.getByLabelText("Protocol"), "serial");
  const picker = screen.getByLabelText("Serial port on this PC");
  expect(picker).toHaveValue("");
  expect(await screen.findByRole("option", { name: "COM3 (FTDI USB Serial)" })).toBeInTheDocument();
  await user.selectOptions(picker, "COM4");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.serialSetPort).toHaveBeenCalledWith("new-id", "COM4");
  expect(vi.mocked(api.serialSetPort).mock.invocationCallOrder[0]).toBeGreaterThan(
    vi.mocked(api.sessionSave).mock.invocationCallOrder[0],
  );
  expect(onClose).toHaveBeenCalled();
});

test("serial editor shows the stored port while unplugged and can clear it", async () => {
  vi.mocked(api.sessionGet).mockResolvedValueOnce(serialDetail);
  vi.mocked(api.serialGetPort).mockResolvedValueOnce("COM7");
  vi.mocked(api.serialListPorts).mockResolvedValue([{ name: "COM3", label: null }]);
  vi.mocked(api.sessionSave).mockResolvedValueOnce("s1");
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: "s1", folderId: null }} folders={[]} onClose={() => {}} />);
  expect(await screen.findByRole("option", { name: "COM7 (not connected)" })).toBeInTheDocument();
  expect(api.serialGetPort).toHaveBeenCalledWith("s1");
  const picker = screen.getByLabelText("Serial port on this PC");
  expect(picker).toHaveValue("COM7");
  await user.selectOptions(picker, "");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.serialSetPort).toHaveBeenCalledWith("s1", "");
});

test("serial editor leaves an unchanged port alone", async () => {
  vi.mocked(api.sessionGet).mockResolvedValueOnce(serialDetail);
  vi.mocked(api.serialGetPort).mockResolvedValueOnce("COM3");
  vi.mocked(api.serialListPorts).mockResolvedValue([{ name: "COM3", label: null }]);
  const onClose = vi.fn();
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: "s1", folderId: null }} folders={[]} onClose={onClose} />);
  await screen.findByRole("option", { name: "COM3" });
  expect(screen.getByLabelText("Serial port on this PC")).toHaveValue("COM3");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(onClose).toHaveBeenCalled();
  expect(api.serialSetPort).not.toHaveBeenCalled();
});

test("a failed port write keeps the editor open, and saving again only retries the port", async () => {
  vi.mocked(api.serialListPorts).mockResolvedValue([{ name: "COM3", label: null }]);
  vi.mocked(api.serialSetPort).mockRejectedValueOnce(new ApiError("vault.io"));
  const onClose = vi.fn();
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={onClose} />);
  await user.type(screen.getByLabelText("Name"), "console");
  await user.selectOptions(screen.getByLabelText("Protocol"), "serial");
  await screen.findByRole("option", { name: "COM3" });
  await user.selectOptions(screen.getByLabelText("Serial port on this PC"), "COM3");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByRole("alert")).toBeInTheDocument();
  expect(onClose).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledTimes(1);
  expect(api.serialSetPort).toHaveBeenCalledTimes(2);
  expect(onClose).toHaveBeenCalled();
});

test("a port declined in the core's question keeps the editor open without an error", async () => {
  vi.mocked(api.serialListPorts).mockResolvedValue([
    { name: "COM3", label: null },
    { name: "COM4", label: null },
  ]);
  vi.mocked(api.serialSetPort).mockResolvedValueOnce(false);
  const onClose = vi.fn();
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={onClose} />);
  await user.type(screen.getByLabelText("Name"), "console");
  await user.selectOptions(screen.getByLabelText("Protocol"), "serial");
  await screen.findByRole("option", { name: "COM3" });
  await user.selectOptions(screen.getByLabelText("Serial port on this PC"), "COM3");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(onClose).not.toHaveBeenCalled();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  await user.selectOptions(screen.getByLabelText("Serial port on this PC"), "COM4");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledTimes(1);
  expect(api.serialSetPort).toHaveBeenLastCalledWith(expect.anything(), "COM4");
  expect(onClose).toHaveBeenCalled();
});

test("a further change after a declined port is saved too", async () => {
  vi.mocked(api.serialListPorts).mockResolvedValue([
    { name: "COM3", label: null },
    { name: "COM4", label: null },
  ]);
  vi.mocked(api.serialSetPort).mockResolvedValueOnce(false);
  vi.mocked(api.sessionGet).mockResolvedValueOnce({ ...serialDetail, modifiedMs: 77 });
  const onClose = vi.fn();
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={onClose} />);
  await user.type(screen.getByLabelText("Name"), "console");
  await user.selectOptions(screen.getByLabelText("Protocol"), "serial");
  await screen.findByRole("option", { name: "COM3" });
  await user.selectOptions(screen.getByLabelText("Serial port on this PC"), "COM3");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(onClose).not.toHaveBeenCalled();
  await user.type(screen.getByLabelText("Name"), " 2");
  await user.selectOptions(screen.getByLabelText("Serial port on this PC"), "COM4");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledTimes(2);
  // Based on what was just saved: not a change from elsewhere.
  expect(api.sessionSave).toHaveBeenLastCalledWith(expect.objectContaining({ name: "console 2", baseModifiedMs: 77 }));
  const [first, second] = vi.mocked(api.sessionSave).mock.calls.map(([i]) => i.id);
  expect(second).toBe(first);
  expect(onClose).toHaveBeenCalled();
});

test("a colleague's change while the core asks about the port is not taken for the own save", async () => {
  vi.mocked(api.serialListPorts).mockResolvedValue([{ name: "COM3", label: null }]);
  let modifiedMs = 77;
  vi.mocked(api.sessionGet).mockImplementationOnce(async () => ({ ...serialDetail, modifiedMs }));
  // The question stays open for a while: the colleague saves, then the user says no.
  vi.mocked(api.serialSetPort).mockImplementationOnce(async () => {
    modifiedMs = 99;
    return false;
  });
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.type(screen.getByLabelText("Name"), "console");
  await user.selectOptions(screen.getByLabelText("Protocol"), "serial");
  await screen.findByRole("option", { name: "COM3" });
  await user.selectOptions(screen.getByLabelText("Serial port on this PC"), "COM3");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await user.type(screen.getByLabelText("Name"), " 2");
  await user.click(screen.getByRole("button", { name: "Save" }));
  // The core compares it with 99 and asks before it saves over the colleague's change.
  expect(api.sessionSave).toHaveBeenLastCalledWith(expect.objectContaining({ name: "console 2", baseModifiedMs: 77, overwrite: false }));
});

const VM = "0a1b2c3d-0000-4000-8000-000000000001";

it("editor shows VM field and PowerShell hint for hyperv", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  expect(screen.queryByLabelText("Virtual machine (ID)")).not.toBeInTheDocument();
  await user.selectOptions(screen.getByLabelText("Protocol"), "hyperv");
  expect(screen.getByLabelText("Virtual machine (ID)")).toBeInTheDocument();
  expect(screen.getByText("Get-VM | Select-Object Name, Id")).toBeInTheDocument();
  expect(screen.getByLabelText("Port")).toHaveValue(2179);
  const writeText = vi.fn(async () => {});
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
  await user.click(screen.getByRole("button", { name: "Copy" }));
  expect(writeText).toHaveBeenCalledWith("Get-VM | Select-Object Name, Id");
});

it("hyperv editor needs a GUID and saves it", async () => {
  const user = userEvent.setup();
  render(<SessionEditor target={{ sessionId: null, folderId: null }} folders={[]} onClose={() => {}} />);
  await user.type(screen.getByLabelText("Name"), "vm");
  await user.type(screen.getByLabelText("Host"), "hv.example");
  await user.selectOptions(screen.getByLabelText("Protocol"), "hyperv");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).not.toHaveBeenCalled();
  await user.type(screen.getByLabelText("Virtual machine (ID)"), "Win11");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).not.toHaveBeenCalled();
  expect(screen.getByText(/Get-VM \| Select-Object Name, Id/, { selector: ".error-text" })).toBeInTheDocument();
  await user.clear(screen.getByLabelText("Virtual machine (ID)"));
  await user.type(screen.getByLabelText("Virtual machine (ID)"), VM);
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.sessionSave).toHaveBeenCalledWith(
    expect.objectContaining({ protocol: "hyperv", port: 2179, options: expect.objectContaining({ hypervVm: VM }) }),
  );
});
