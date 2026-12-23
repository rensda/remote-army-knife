import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import MenuBar from "./MenuBar";

function setup() {
  const onSelect = vi.fn();
  render(<MenuBar menus={[{ key: "file", items: [{ label: "New vault", onSelect }] }]} />);
  return { onSelect, file: screen.getByRole("menuitem", { name: "File" }) };
}

test.each(["{Enter}", "{Enter>5/}", "[Space]"])("%s opens a menu and does not choose its first item", async (keys) => {
  const { onSelect, file } = setup();
  file.focus();
  await userEvent.keyboard(keys);
  expect(screen.getByRole("menuitem", { name: "New vault" })).toHaveFocus();
  expect(onSelect).not.toHaveBeenCalled();
  await userEvent.keyboard("{Enter}");
  expect(onSelect).toHaveBeenCalledTimes(1);
});

test("a screen reader opens a menu with a click of its own", () => {
  const { file } = setup();
  fireEvent.click(file); // no mouse button in it
  expect(screen.getByRole("menu")).toBeInTheDocument();
});

test("the mouse opens a menu and closes it again", async () => {
  const { file } = setup();
  await userEvent.click(file);
  expect(screen.getByRole("menu")).toBeInTheDocument();
  await userEvent.click(file);
  expect(screen.queryByRole("menu")).not.toBeInTheDocument();
  fireEvent.mouseDown(file);
  expect(screen.getByRole("menu")).toBeInTheDocument();
});
