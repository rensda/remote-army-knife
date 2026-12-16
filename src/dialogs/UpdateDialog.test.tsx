import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import UpdateDialog, { releasedText } from "./UpdateDialog";
import { SettingsDialog } from "./SimpleDialogs";
import { api, ApiError } from "../api";
import { listenForUpdateEvents, useUpdate } from "../stores/update";
import { useVault } from "../stores/vault";
import type { UpdateCheck } from "../types";

const listeners = vi.hoisted(() => new Map<string, (e: { payload: unknown }) => unknown>());
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: (e: { payload: unknown }) => unknown) => {
    listeners.set(name, cb);
    return () => listeners.delete(name);
  }),
}));
vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      updateCheck: vi.fn(),
      updateInstall: vi.fn(async () => {}),
      updateCancel: vi.fn(async () => {}),
      updateOpenPage: vi.fn(async () => {}),
      settingsSet: vi.fn(async () => {}),
    },
  };
});

const base: UpdateCheck = { status: "upToDate", current: "1.3.0", version: null, released: null, notes: null, action: null };
const found: UpdateCheck = {
  status: "available",
  current: "1.3.0",
  version: "1.4.0",
  released: "2026-12-01T10:00:00Z",
  notes: "Fix A\nFix B",
  action: "install",
};

beforeEach(() => {
  vi.clearAllMocks();
  listeners.clear();
  useUpdate.setState({ available: null, progress: null });
});

test("dialog_states", async () => {
  let resolve!: (c: UpdateCheck) => void;
  vi.mocked(api.updateCheck).mockReturnValueOnce(new Promise((r) => (resolve = r)));
  render(<UpdateDialog onClose={() => {}} />);
  expect(api.updateCheck).toHaveBeenCalledWith(true);
  expect(screen.getByText("Checking for updates…")).toBeInTheDocument();
  await act(async () => resolve(base));
  expect(screen.getByText("RAK is up to date (version 1.3.0).")).toBeInTheDocument();
});

test("available_install_shows_version_date_notes_and_install_button", async () => {
  vi.mocked(api.updateCheck).mockResolvedValue(found);
  render(<UpdateDialog onClose={() => {}} />);
  expect(await screen.findByText(/Version 1\.4\.0 from /)).toBeInTheDocument();
  expect(screen.getByText(/Fix A/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Install now" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Open download page" })).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Install now" }));
  expect(api.updateInstall).toHaveBeenCalled();
});

test("available_link_offers_the_download_page", async () => {
  vi.mocked(api.updateCheck).mockResolvedValue({ ...found, action: "link" });
  render(<UpdateDialog onClose={() => {}} />);
  await userEvent.click(await screen.findByRole("button", { name: "Open download page" }));
  expect(api.updateOpenPage).toHaveBeenCalled();
  expect(screen.queryByRole("button", { name: "Install now" })).not.toBeInTheDocument();
});

test("error_and_invalid_states_offer_a_retry", async () => {
  vi.mocked(api.updateCheck).mockResolvedValueOnce({ ...base, status: "error" });
  render(<UpdateDialog onClose={() => {}} />);
  expect(await screen.findByText("Could not connect to GitHub.")).toBeInTheDocument();
  vi.mocked(api.updateCheck).mockResolvedValueOnce({ ...base, status: "invalid" });
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText("The new version could not be verified.")).toBeInTheDocument();
  expect(api.updateCheck).toHaveBeenCalledTimes(2);
});

test("a_rejected_check_shows_the_error_state", async () => {
  vi.mocked(api.updateCheck).mockRejectedValue(new ApiError("unknown"));
  render(<UpdateDialog onClose={() => {}} />);
  expect(await screen.findByText("Could not connect to GitHub.")).toBeInTheDocument();
});

test("notes_are_plain_text", async () => {
  const notes = "<img src=x onerror=alert(1)>\n[x](javascript:alert(1))";
  vi.mocked(api.updateCheck).mockResolvedValue({ ...found, notes });
  const { container } = render(<UpdateDialog onClose={() => {}} />);
  await screen.findByText(/onerror=alert\(1\)/);
  expect(container.querySelector("img")).toBeNull();
  expect(container.querySelector("a")).toBeNull();
  expect(container.textContent).toContain("[x](javascript:alert(1))");
});

test("install_shows_progress_and_cancel", async () => {
  await listenForUpdateEvents();
  vi.mocked(api.updateCheck).mockResolvedValue(found);
  let finish!: () => void;
  vi.mocked(api.updateInstall).mockReturnValueOnce(new Promise<void>((r) => (finish = r)));
  render(<UpdateDialog onClose={() => {}} />);
  await userEvent.click(await screen.findByRole("button", { name: "Install now" }));
  await act(async () => listeners.get("update-progress")!({ payload: { received: 50, total: 200 } }));
  expect(screen.getByText("Downloading… 25 %")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(api.updateCancel).toHaveBeenCalled();
  await act(async () => finish());
});

test("a_cancelled_install_returns_silently_to_the_available_state", async () => {
  vi.mocked(api.updateCheck).mockResolvedValue(found);
  vi.mocked(api.updateInstall).mockRejectedValueOnce(new ApiError("update.cancelled"));
  render(<UpdateDialog onClose={() => {}} />);
  await userEvent.click(await screen.findByRole("button", { name: "Install now" }));
  await waitFor(() => expect(screen.getByRole("button", { name: "Install now" })).toBeEnabled());
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("a_failed_install_shows_the_error_text", async () => {
  vi.mocked(api.updateCheck).mockResolvedValue(found);
  vi.mocked(api.updateInstall).mockRejectedValueOnce(new ApiError("update.checksum"));
  render(<UpdateDialog onClose={() => {}} />);
  await userEvent.click(await screen.findByRole("button", { name: "Install now" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/checksum/);
  expect(screen.getByRole("button", { name: "Install now" })).toBeInTheDocument();
});

test("opened_with_an_event_payload_it_does_not_check_again", async () => {
  render(<UpdateDialog initial={found} onClose={() => {}} />);
  expect(await screen.findByText(/Version 1\.4\.0 from /)).toBeInTheDocument();
  expect(api.updateCheck).not.toHaveBeenCalled();
});

test("setting_toggles_start_check", async () => {
  const settings = {
    language: null,
    recentVaults: [],
    autolockMinutes: 15,
    copyOnSelect: true,
    updateCheckOnStart: true,
    updateLastCheckMs: 5,
  };
  useVault.setState({ settings });
  render(<SettingsDialog onClose={() => {}} />);
  const box = screen.getByRole("switch", { name: /Check for updates on start/ });
  expect(box).toBeChecked();
  await userEvent.click(box);
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(api.settingsSet).toHaveBeenCalledWith(expect.objectContaining({ updateCheckOnStart: false, updateLastCheckMs: 5 }));
});

test("start_check_result_replaces_the_hint", async () => {
  await listenForUpdateEvents();
  await act(async () => listeners.get("update-available")!({ payload: found }));
  expect(useUpdate.getState().available).toEqual(found);
  await act(async () => listeners.get("update-available")!({ payload: base }));
  expect(useUpdate.getState().available).toBeNull();
});

test("manual_check_updates_the_hint", async () => {
  useUpdate.setState({ available: found });
  vi.mocked(api.updateCheck).mockResolvedValueOnce(base);
  const { unmount } = render(<UpdateDialog onClose={() => {}} />);
  await screen.findByText("RAK is up to date (version 1.3.0).");
  expect(useUpdate.getState().available).toBeNull();
  unmount();
  vi.mocked(api.updateCheck).mockResolvedValueOnce(found);
  render(<UpdateDialog onClose={() => {}} />);
  await screen.findByText(/Version 1\.4\.0 from /);
  expect(useUpdate.getState().available).toEqual(found);
});

test("later_hides_the_hint", async () => {
  useUpdate.setState({ available: found });
  const onClose = vi.fn();
  render(<UpdateDialog initial={found} onClose={onClose} />);
  await userEvent.click(screen.getByRole("button", { name: "Later" }));
  expect(useUpdate.getState().available).toBeNull();
  expect(onClose).toHaveBeenCalled();
});

test("dialog_from_the_hint_can_check_again", async () => {
  useUpdate.setState({ available: found });
  vi.mocked(api.updateCheck).mockResolvedValueOnce(base);
  render(<UpdateDialog initial={found} onClose={() => {}} />);
  expect(api.updateCheck).not.toHaveBeenCalled();
  await userEvent.click(screen.getByRole("button", { name: "Check again" }));
  expect(api.updateCheck).toHaveBeenCalledWith(true);
  await screen.findByText("RAK is up to date (version 1.3.0).");
  expect(useUpdate.getState().available).toBeNull();
});

test("install_after_the_core_forgot_rechecks", async () => {
  vi.mocked(api.updateInstall).mockRejectedValueOnce(new ApiError("update.not_checked"));
  vi.mocked(api.updateCheck).mockResolvedValueOnce(found);
  render(<UpdateDialog initial={found} onClose={() => {}} />);
  await userEvent.click(screen.getByRole("button", { name: "Install now" }));
  await waitFor(() => expect(api.updateCheck).toHaveBeenCalledTimes(1));
  expect(await screen.findByRole("button", { name: "Install now" })).toBeEnabled();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(api.updateInstall).toHaveBeenCalledTimes(1);
});

test("progress_is_indeterminate_until_the_first_event", async () => {
  await listenForUpdateEvents();
  let finish!: () => void;
  vi.mocked(api.updateInstall).mockReturnValueOnce(new Promise<void>((r) => (finish = r)));
  const { container } = render(<UpdateDialog initial={found} onClose={() => {}} />);
  await userEvent.click(screen.getByRole("button", { name: "Install now" }));
  const bar = container.querySelector("progress")!;
  expect(bar).not.toHaveAttribute("value");
  expect(screen.getByText("Downloading…")).toBeInTheDocument();
  await act(async () => listeners.get("update-progress")!({ payload: { received: 0, total: 0 } }));
  expect(container.querySelector("progress")).not.toHaveAttribute("value");
  await act(async () => listeners.get("update-progress")!({ payload: { received: 1048576, total: 4194304 } }));
  expect(container.querySelector("progress")).toHaveAttribute("value", "25");
  expect(screen.getByText("Downloading… 25 %")).toBeInTheDocument();
  expect(screen.getByText("1.0 of 4.0 MB")).toBeInTheDocument();
  await act(async () => finish());
});

test("link_with_file_shows_name_and_hash", async () => {
  const file = { name: "RAK-1.4.0-portable-x64.zip", sha256: "ab".repeat(32) };
  const { unmount } = render(<UpdateDialog initial={{ ...found, action: "link", file }} onClose={() => {}} />);
  expect(screen.getByText("File for this computer: RAK-1.4.0-portable-x64.zip")).toBeInTheDocument();
  const hash = screen.getByText(`SHA-256: ${file.sha256}`);
  expect(hash).toHaveClass("selectable");
  expect(screen.getByText(/Get-FileHash in PowerShell/)).toBeInTheDocument();
  unmount();
  render(<UpdateDialog initial={{ ...found, action: "install", file }} onClose={() => {}} />);
  expect(screen.queryByText(/SHA-256/)).not.toBeInTheDocument();
});

test("linux_files_name_sha256sum", () => {
  for (const name of ["RAK_1.9.0_x64.AppImage", "RAK_1.9.0_x64.deb"]) {
    const file = { name, sha256: "cd".repeat(32) };
    const { unmount } = render(<UpdateDialog initial={{ ...found, action: "link", file }} onClose={() => {}} />);
    expect(screen.getByText(`File for this computer: ${name}`)).toBeInTheDocument();
    expect(screen.getByText(/sha256sum in a terminal/)).toBeInTheDocument();
    expect(screen.queryByText(/Get-FileHash/)).not.toBeInTheDocument();
    unmount();
  }
});

test("release_date_is_the_same_day_west_of_utc", () => {
  vi.stubEnv("TZ", "America/Los_Angeles");
  try {
    // UTC midnight of this day is still the 14th in Los Angeles.
    expect(new Date("2026-12-15").getDate()).toBe(14);
    expect(releasedText("2026-12-15", "en-US")).toBe("12/15/2026");
    expect(releasedText("2026-12-15", "de")).toBe("15.12.2026");
    expect(releasedText(null, "en")).toBe("");
    expect(releasedText("not a date", "en")).toBe("not a date");
  } finally {
    vi.unstubAllEnvs();
  }
});
