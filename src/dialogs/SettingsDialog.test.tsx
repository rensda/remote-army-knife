import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import { SettingsDialog } from "./SimpleDialogs";
import { api } from "../api";
import { useVault } from "../stores/vault";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, settingsSet: vi.fn(async () => {}) } };
});

const base = { language: null, recentVaults: [], autolockMinutes: 15, copyOnSelect: true };

beforeEach(() => vi.clearAllMocks());

test("kerberos_server_is_saved_trimmed", async () => {
  useVault.setState({ settings: base });
  render(<SettingsDialog onClose={() => {}} />);
  const field = screen.getByRole("textbox", { name: "Kerberos server" });
  expect(field).toHaveValue("");
  await userEvent.type(field, " dc1.corp.example:88 ");
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(api.settingsSet).toHaveBeenCalledWith(expect.objectContaining({ kerberosKdc: "dc1.corp.example:88" }));
});

test("empty_kerberos_server_means_dns", async () => {
  useVault.setState({ settings: { ...base, kerberosKdc: "dc1" } });
  render(<SettingsDialog onClose={() => {}} />);
  const field = screen.getByRole("textbox", { name: "Kerberos server" });
  expect(field).toHaveValue("dc1");
  await userEvent.clear(field);
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(api.settingsSet).toHaveBeenCalledWith(expect.objectContaining({ kerberosKdc: null }));
});

test("appearance_is_saved_and_applied_after_the_save", async () => {
  useVault.setState({ settings: base });
  document.documentElement.removeAttribute("data-theme");
  render(<SettingsDialog onClose={() => {}} />);
  const group = screen.getByRole("radiogroup", { name: "Appearance" });
  expect(within(group).getByRole("radio", { name: "System" })).toBeChecked();
  await userEvent.click(within(group).getByRole("radio", { name: "Dark" }));
  expect(document.documentElement.dataset.theme).not.toBe("dark");
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(api.settingsSet).toHaveBeenCalledWith(expect.objectContaining({ appearance: "dark" }));
  expect(document.documentElement.dataset.theme).toBe("dark");
});
