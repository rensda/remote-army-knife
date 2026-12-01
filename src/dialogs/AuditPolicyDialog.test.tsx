import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import AuditPolicyDialog from "./AuditPolicyDialog";
import { api, ApiError } from "../api";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      auditPolicyGet: vi.fn(async () => ({
        maxAgeDays: 730,
        maxEntries: 50000,
        minAgeDays: 90,
        minEntries: 1000,
        modifiedMs: 0,
        modifiedBy: null,
      })),
      auditPolicySet: vi.fn(async () => {}),
    },
  };
});

beforeEach(() => vi.clearAllMocks());

async function typeDays(value: string) {
  const user = userEvent.setup();
  const days = await screen.findByLabelText("Keep entries for (days)");
  await waitFor(() => expect(days).toHaveValue(730));
  await user.clear(days);
  await user.type(days, value);
  return user;
}

test("saves the retention and closes", async () => {
  const onClose = vi.fn();
  const onSaved = vi.fn();
  render(<AuditPolicyDialog onClose={onClose} onSaved={onSaved} />);
  const user = await typeDays("365");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(api.auditPolicySet).toHaveBeenCalledWith(365, 50000);
  await waitFor(() => expect(onClose).toHaveBeenCalled());
  expect(onSaved).toHaveBeenCalled();
});

test("a declined confirmation is a quiet cancel", async () => {
  vi.mocked(api.auditPolicySet).mockRejectedValueOnce(new ApiError("audit.cancelled"));
  const onClose = vi.fn();
  render(<AuditPolicyDialog onClose={onClose} onSaved={() => {}} />);
  const user = await typeDays("100");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.auditPolicySet).toHaveBeenCalled());
  expect(document.querySelector(".error-text")).toBeNull();
  expect(onClose).not.toHaveBeenCalled();
});

test("values below the minimum cannot be saved", async () => {
  render(<AuditPolicyDialog onClose={() => {}} onSaved={() => {}} />);
  await typeDays("10");
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
});
