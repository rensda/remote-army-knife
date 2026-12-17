import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import CredentialsDialog from "./CredentialsDialog";
import { api, ApiError } from "../api";
import type { CredentialDto, CredentialSaveResult } from "../types";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      credentialsList: vi.fn(),
      credentialSave: vi.fn(),
      credentialDelete: vi.fn(async () => {}),
      credentialReveal: vi.fn(async () => "geheim"),
      credentialCopy: vi.fn(async () => {}),
      credentialMergeCandidates: vi.fn(async () => []),
      credentialMerge: vi.fn(async () => "new-id"),
      vaultStatus: vi.fn(async () => ({ unlocked: true, path: "p", name: "n", recovery: null })),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
    },
  };
});

const admin: CredentialDto = {
  id: "c1",
  name: "Domain-Admin",
  username: "CORP\\admin",
  notes: "",
  hasPassword: true,
  usedBy: ["dc01", "web01"],
  modifiedMs: 2000,
  modifiedBy: "a@pc1",
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(api.credentialsList).mockResolvedValue([admin]);
  vi.mocked(api.credentialMergeCandidates).mockResolvedValue([]);
});

test("lists_entries_with_usage", async () => {
  render(<CredentialsDialog onClose={() => {}} />);
  const row = (await screen.findByText("Domain-Admin")).closest("tr")!;
  expect(row).toHaveTextContent("CORP\\admin");
  expect(row).toHaveTextContent("2");
});

test("new_entry_is_saved", async () => {
  const user = userEvent.setup();
  vi.mocked(api.credentialSave).mockResolvedValue({ kind: "saved", id: "c2" });
  render(<CredentialsDialog onClose={() => {}} />);
  await screen.findByText("Domain-Admin");
  await user.click(screen.getByRole("button", { name: "New entry" }));
  await user.type(screen.getByLabelText("Name"), "root Unraid");
  await user.type(screen.getByLabelText("User name"), "root");
  await user.type(screen.getByLabelText("Password"), "pw1");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.credentialSave).toHaveBeenCalledWith({
    id: null,
    name: "root Unraid",
    username: "root",
    password: "pw1",
    notes: "",
    allowDuplicate: false,
    baseModifiedMs: null,
    overwrite: false,
  });
});

test("duplicate_offers_the_existing_entry", async () => {
  const user = userEvent.setup();
  vi.mocked(api.credentialSave).mockResolvedValueOnce({ kind: "duplicate", id: "c1", name: "Domain-Admin" });
  vi.mocked(api.credentialSave).mockResolvedValueOnce({ kind: "saved", id: "c3" });
  render(<CredentialsDialog onClose={() => {}} />);
  await screen.findByText("Domain-Admin");
  await user.click(screen.getByRole("button", { name: "New entry" }));
  await user.type(screen.getByLabelText("Name"), "Admin 2");
  await user.type(screen.getByLabelText("User name"), "CORP\\admin");
  await user.type(screen.getByLabelText("Password"), "same");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByText(/already exists as/)).toHaveTextContent("Domain-Admin");
  await user.click(screen.getByRole("button", { name: "Save anyway" }));
  expect(api.credentialSave).toHaveBeenLastCalledWith(expect.objectContaining({ name: "Admin 2", allowDuplicate: true }));
});

test("using_the_existing_entry_saves_nothing", async () => {
  const user = userEvent.setup();
  vi.mocked(api.credentialSave).mockResolvedValueOnce({ kind: "duplicate", id: "c1", name: "Domain-Admin" });
  render(<CredentialsDialog onClose={() => {}} />);
  await screen.findByText("Domain-Admin");
  await user.click(screen.getByRole("button", { name: "New entry" }));
  await user.type(screen.getByLabelText("Name"), "Admin 2");
  await user.type(screen.getByLabelText("User name"), "x");
  await user.type(screen.getByLabelText("Password"), "same");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await user.click(await screen.findByRole("button", { name: "Use “Domain-Admin”" }));
  expect(api.credentialSave).toHaveBeenCalledTimes(1);
  expect(screen.queryByLabelText("Name")).not.toBeInTheDocument();
});

test("delete_of_used_entry_asks_and_names_sessions", async () => {
  const user = userEvent.setup();
  render(<CredentialsDialog onClose={() => {}} />);
  const row = (await screen.findByText("Domain-Admin")).closest("tr")!;
  await user.click(within(row).getByRole("button", { name: "Delete" }));
  const ask = screen.getByRole("alertdialog");
  expect(ask).toHaveTextContent("dc01, web01");
  await user.click(within(ask).getByRole("button", { name: "Yes" }));
  expect(api.credentialDelete).toHaveBeenCalledWith("c1");
});

test("reveal_and_copy_use_the_credential_commands", async () => {
  const user = userEvent.setup();
  render(<CredentialsDialog onClose={() => {}} />);
  const row = (await screen.findByText("Domain-Admin")).closest("tr")!;
  await user.click(within(row).getByRole("button", { name: "Edit" }));
  await user.click(screen.getByRole("button", { name: "Show" }));
  expect(api.credentialReveal).toHaveBeenCalledWith("c1");
  expect(screen.getByLabelText("Password")).toHaveValue("geheim");
  await user.click(screen.getByRole("button", { name: "Copy" }));
  expect(api.credentialCopy).toHaveBeenCalledWith("c1");
});

test("merge_section_shows_groups_and_merges_with_a_name", async () => {
  const user = userEvent.setup();
  vi.mocked(api.credentialMergeCandidates).mockResolvedValue([
    {
      username: "root",
      sessions: [
        { id: "s1", name: "nas" },
        { id: "s2", name: "unraid" },
      ],
    },
  ]);
  render(<CredentialsDialog onClose={() => {}} />);
  await screen.findByText("Domain-Admin");
  await user.click(screen.getByRole("button", { name: "Find identical credentials" }));
  const group = (await screen.findByText("nas, unraid")).closest("li")!;
  const name = within(group).getByLabelText("Name for the new entry");
  await user.clear(name);
  await user.type(name, "root Lab");
  await user.click(within(group).getByRole("button", { name: "Merge" }));
  expect(api.credentialMerge).toHaveBeenCalledWith(["s1", "s2"], "root Lab");
});

test("merge_links_to_an_existing_entry_without_asking_for_a_name", async () => {
  const user = userEvent.setup();
  vi.mocked(api.credentialMergeCandidates).mockResolvedValue([
    { username: "root", sessions: [{ id: "s1", name: "nas" }], existing: { id: "c1", name: "Domain-Admin" } },
  ]);
  render(<CredentialsDialog onClose={() => {}} />);
  await screen.findByText("Domain-Admin");
  await user.click(screen.getByRole("button", { name: "Find identical credentials" }));
  const group = (await screen.findByText("nas")).closest("li")!;
  expect(within(group).queryByLabelText("Name for the new entry")).not.toBeInTheDocument();
  await user.click(within(group).getByRole("button", { name: "Link to “Domain-Admin”" }));
  expect(api.credentialMerge).toHaveBeenCalledWith(["s1"], "");
});

test("changing_the_password_lists_every_affected_session_and_asks", async () => {
  const user = userEvent.setup();
  vi.mocked(api.credentialSave).mockResolvedValue({ kind: "saved", id: "c1" });
  render(<CredentialsDialog onClose={() => {}} />);
  const row = (await screen.findByText("Domain-Admin")).closest("tr")!;
  await user.click(within(row).getByRole("button", { name: "Edit" }));
  await user.type(screen.getByLabelText("Password"), "neu");
  await user.click(screen.getByRole("button", { name: "Save" }));
  const ask = screen.getByRole("alertdialog");
  expect(ask).toHaveTextContent("2 sessions");
  expect(within(ask).getByText("dc01")).toBeInTheDocument();
  expect(within(ask).getByText("web01")).toBeInTheDocument();
  expect(api.credentialSave).not.toHaveBeenCalled();
  await user.click(within(ask).getByRole("button", { name: "Yes" }));
  expect(api.credentialSave).toHaveBeenCalledWith(expect.objectContaining({ id: "c1", password: "neu" }));
});

test("password_change_can_be_cancelled", async () => {
  const user = userEvent.setup();
  render(<CredentialsDialog onClose={() => {}} />);
  const row = (await screen.findByText("Domain-Admin")).closest("tr")!;
  await user.click(within(row).getByRole("button", { name: "Edit" }));
  await user.type(screen.getByLabelText("Password"), "neu");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await user.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "No" }));
  expect(api.credentialSave).not.toHaveBeenCalled();
  expect(screen.getByLabelText("Password")).toHaveValue("neu");
});

test("renaming_without_password_change_needs_no_question", async () => {
  const user = userEvent.setup();
  vi.mocked(api.credentialSave).mockResolvedValue({ kind: "saved", id: "c1" });
  render(<CredentialsDialog onClose={() => {}} />);
  const row = (await screen.findByText("Domain-Admin")).closest("tr")!;
  await user.click(within(row).getByRole("button", { name: "Edit" }));
  await user.type(screen.getByLabelText("Name"), "-neu");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(api.credentialSave).toHaveBeenCalledWith(expect.objectContaining({ name: "Domain-Admin-neu", password: null }));
});

test("credential_changed_elsewhere_asks_then_overwrites", async () => {
  const user = userEvent.setup();
  vi.mocked(api.credentialSave).mockRejectedValueOnce(new ApiError("credential.changed_elsewhere", "b@pc2"));
  vi.mocked(api.credentialSave).mockResolvedValueOnce({ kind: "saved", id: "c1" });
  render(<CredentialsDialog onClose={() => {}} />);
  const row = (await screen.findByText("Domain-Admin")).closest("tr")!;
  await user.click(within(row).getByRole("button", { name: "Edit" }));
  await user.type(screen.getByLabelText("Name"), "-neu");
  await user.click(screen.getByRole("button", { name: "Save" }));
  const ask = await screen.findByRole("alertdialog");
  expect(ask).toHaveTextContent("b@pc2 has changed this in the meantime. Save your version?");
  await user.click(within(ask).getByRole("button", { name: "Yes" }));
  expect(api.credentialSave).toHaveBeenNthCalledWith(1, expect.objectContaining({ id: "c1", baseModifiedMs: 2000, overwrite: false }));
  expect(api.credentialSave).toHaveBeenNthCalledWith(2, expect.objectContaining({ id: "c1", baseModifiedMs: 2000, overwrite: true }));
  expect(screen.queryByLabelText("Name")).not.toBeInTheDocument();
});

test("a_new_entry_the_core_keeps_is_not_sent_twice", async () => {
  const user = userEvent.setup();
  vi.mocked(api.credentialSave).mockRejectedValueOnce(new ApiError("vault.busy", "b@pc2"));
  render(<CredentialsDialog onClose={() => {}} />);
  await screen.findByText("Domain-Admin");
  await user.click(screen.getByRole("button", { name: "New entry" }));
  await user.type(screen.getByLabelText("Name"), "root Unraid");
  await user.type(screen.getByLabelText("User name"), "root");
  await user.click(screen.getByRole("button", { name: "Save" }));
  // the change waits in the core; the save-problem dialog takes over, the form is gone
  expect(screen.queryByLabelText("Name")).not.toBeInTheDocument();
  expect(api.credentialSave).toHaveBeenCalledTimes(1);
});

test("save_is_disabled_while_saving", async () => {
  const user = userEvent.setup();
  let finish!: (r: CredentialSaveResult) => void;
  vi.mocked(api.credentialSave).mockImplementationOnce(() => new Promise<CredentialSaveResult>((r) => (finish = r)));
  render(<CredentialsDialog onClose={() => {}} />);
  await screen.findByText("Domain-Admin");
  await user.click(screen.getByRole("button", { name: "New entry" }));
  await user.type(screen.getByLabelText("Name"), "root Unraid");
  await user.type(screen.getByLabelText("User name"), "root");
  const save = screen.getByRole("button", { name: "Save" });
  await user.click(save);
  expect(save).toBeDisabled();
  await user.click(save);
  expect(api.credentialSave).toHaveBeenCalledTimes(1);
  await act(async () => finish({ kind: "saved", id: "c2" }));
  expect(screen.queryByLabelText("Name")).not.toBeInTheDocument();
});

test("credentials_dialog_saves_without_username", async () => {
  const user = userEvent.setup();
  vi.mocked(api.credentialSave).mockResolvedValue({ kind: "saved", id: "c3" });
  render(<CredentialsDialog onClose={() => {}} />);
  await screen.findByText("Domain-Admin");
  await user.click(screen.getByRole("button", { name: "New entry" }));
  await user.type(screen.getByLabelText("Name"), "VNC Unraid");
  await user.type(screen.getByLabelText("Password"), "vncpw");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.credentialSave).toHaveBeenCalledWith(expect.objectContaining({ name: "VNC Unraid", username: "", password: "vncpw" }));
});
