import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import TargetConfirmDialog from "./TargetConfirmDialog";
import { api, ApiError } from "../api";
import type { TargetChange, TargetDto } from "../types";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, sessionConfirmTarget: vi.fn(async () => true) } };
});

const dto = (over: Partial<TargetDto> = {}): TargetDto => ({
  host: "10.0.0.5",
  port: 22,
  username: "admin",
  protocol: "ssh",
  secretKind: "credential",
  secretName: "Domain-Admin",
  tunnelName: null,
  ...over,
});
const change = (over: Partial<TargetChange> = {}): TargetChange => ({ by: "kollege@pc2", old: dto(), new: dto({ host: "10.0.0.9" }), token: "t1", ...over });

beforeEach(() => vi.clearAllMocks());

test("words both targets from the data", () => {
  render(<TargetConfirmDialog sessionId="s1" change={change()} onConfirmed={() => {}} onWithout={() => {}} onCancel={() => {}} />);
  expect(screen.getByRole("dialog")).toHaveTextContent(
    "created or changed by kollege@pc2: admin@10.0.0.5:22 (SSH, entry “Domain-Admin”) → admin@10.0.0.9:22 (SSH, entry “Domain-Admin”)",
  );
});

test("a binding without protocol and user is still worded", () => {
  render(
    <TargetConfirmDialog
      sessionId="s1"
      change={change({ old: dto({ protocol: null, username: null, secretKind: "none", secretName: null }) })}
      onConfirmed={() => {}}
      onWithout={() => {}}
      onCancel={() => {}}
    />,
  );
  expect(screen.getByRole("dialog")).toHaveTextContent("10.0.0.5:22 →");
});

test("a target changed again meanwhile shows the new one and is not confirmed unseen", async () => {
  const onConfirmed = vi.fn();
  vi.mocked(api.sessionConfirmTarget).mockRejectedValueOnce(
    new ApiError("session.target_unconfirmed", null, null, null, null, change({ new: dto({ host: "10.0.0.66" }), token: "t2" })),
  );
  render(<TargetConfirmDialog sessionId="s1" change={change()} onConfirmed={onConfirmed} onWithout={() => {}} onCancel={() => {}} />);
  await userEvent.click(screen.getByRole("button", { name: "Send and remember" }));
  await waitFor(() => expect(screen.getByRole("dialog")).toHaveTextContent("10.0.0.66"));
  expect(onConfirmed).not.toHaveBeenCalled();
  await userEvent.click(screen.getByRole("button", { name: "Send and remember" }));
  expect(api.sessionConfirmTarget).toHaveBeenLastCalledWith("s1", "t2");
  await waitFor(() => expect(onConfirmed).toHaveBeenCalled());
});
