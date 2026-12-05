import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import LockHolderNotice from "./LockHolderNotice";
import { formatDate } from "../tabs/files/format";
import type { LockHolder } from "../types";

const AT = 1_764_000_000_000;
const time = formatDate(Math.floor(AT / 1000), "en");

function show(holder: LockHolder, onDismiss = () => {}) {
  return render(<LockHolderNotice holder={holder} onDismiss={onDismiss} />);
}

test("a_fresh_lock_warns_as_before", () => {
  const { container } = show({ host: "OFFICE-PC", pid: 4242, state: "open", at: AT });
  expect(screen.getByRole("status")).toHaveTextContent(
    "This vault is also open on OFFICE-PC (process 4242). Changes made in two places at once can conflict.",
  );
  expect(container.firstChild).toHaveClass("notice", "warn");
});

test("a_legacy_lock_warns_with_since", () => {
  const { container } = show({ host: "OFFICE-PC", pid: 4242, state: "legacy", at: AT });
  expect(screen.getByRole("status")).toHaveTextContent(
    `This vault is also open on OFFICE-PC (process 4242) since ${time}. Changes made in two places at once can conflict.`,
  );
  expect(container.firstChild).toHaveClass("warn");
});

test("a_legacy_lock_without_a_time_warns_as_before", () => {
  show({ host: "OFFICE-PC", pid: 4242, state: "legacy", at: null });
  expect(screen.getByRole("status")).toHaveTextContent("This vault is also open on OFFICE-PC (process 4242).");
});

test("a_stale_lock_is_a_quiet_line", () => {
  const { container } = show({ host: "ROG666", pid: 45552, state: "stale", at: AT });
  expect(screen.getByRole("status")).toHaveTextContent(`Last opened on ROG666 at ${time}.`);
  expect(container.firstChild).toHaveClass("notice");
  expect(container.firstChild).not.toHaveClass("warn");
});

test.each(["open", "stale", "legacy"] as const)("each_variant_can_be_dismissed (%s)", async (state) => {
  const onDismiss = vi.fn();
  show({ host: "OFFICE-PC", pid: 4242, state, at: AT }, onDismiss);
  await userEvent.click(screen.getByRole("button", { name: "Close" }));
  expect(onDismiss).toHaveBeenCalled();
});

test("a_time_it_cannot_show_falls_back_to_the_plain_warning", () => {
  const { container } = show({ host: "OFFICE-PC", pid: 4242, state: "stale", at: 9e18 });
  expect(screen.getByRole("status")).toHaveTextContent("This vault is also open on OFFICE-PC (process 4242).");
  expect(container.firstChild).toHaveClass("warn");
});
