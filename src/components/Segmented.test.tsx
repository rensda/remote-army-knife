import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import { Segmented } from "./Segmented";

test("segmented is a radiogroup with one tab stop and arrow keys that wrap", async () => {
  const onChange = vi.fn();
  render(
    <Segmented
      label="Parity"
      value="none"
      onChange={onChange}
      options={[
        { value: "none", label: "None" },
        { value: "even", label: "Even" },
        { value: "odd", label: "Odd" },
      ]}
    />,
  );
  const group = screen.getByRole("radiogroup", { name: "Parity" });
  const radios = within(group).getAllByRole("radio");
  expect(radios.map((r) => r.getAttribute("aria-checked"))).toEqual(["true", "false", "false"]);
  expect(radios.map((r) => r.tabIndex)).toEqual([0, -1, -1]);
  radios[0].focus();
  await userEvent.keyboard("{ArrowLeft}");
  expect(onChange).toHaveBeenLastCalledWith("odd");
  expect(radios[2]).toHaveFocus();
  await userEvent.keyboard("{ArrowRight}");
  expect(onChange).toHaveBeenLastCalledWith("none");
});

test("segmented inside a form never submits it", async () => {
  const onSubmit = vi.fn((e) => e.preventDefault());
  render(
    <form onSubmit={onSubmit}>
      <Segmented
        label="L"
        value="a"
        onChange={() => {}}
        options={[
          { value: "a", label: "A" },
          { value: "b", label: "B" },
        ]}
      />
    </form>,
  );
  await userEvent.click(screen.getByRole("radio", { name: "B" }));
  screen.getByRole("radio", { name: "A" }).focus();
  await userEvent.keyboard("{ArrowRight}{Enter}");
  expect(onSubmit).not.toHaveBeenCalled();
});
