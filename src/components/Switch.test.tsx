import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import { Switch } from "./Switch";

test("switch is a labelled checkbox with role switch and toggles with Space", async () => {
  const onChange = vi.fn();
  render(<Switch checked={false} onChange={onChange} label="Copy on select" />);
  const sw = screen.getByRole("switch", { name: "Copy on select" });
  expect(sw).not.toBeChecked();
  sw.focus();
  await userEvent.keyboard(" ");
  expect(onChange).toHaveBeenCalledWith(true);
  await userEvent.click(screen.getByText("Copy on select"));
  expect(onChange).toHaveBeenCalledTimes(2);
});

test("disabled switch does not change", async () => {
  const onChange = vi.fn();
  render(<Switch checked={false} onChange={onChange} label="Locked" disabled />);
  const sw = screen.getByRole("switch", { name: "Locked" });
  expect(sw).toBeDisabled();
  await userEvent.click(screen.getByText("Locked"));
  await userEvent.click(sw);
  expect(onChange).not.toHaveBeenCalled();
});
