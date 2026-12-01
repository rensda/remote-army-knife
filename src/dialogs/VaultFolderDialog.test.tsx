import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import VaultFolderDialog from "./VaultFolderDialog";
import { FOLDER_ICONS } from "../components/FolderIcon";

function setup(initialIcon: string | null) {
  const onSubmit = vi.fn(async () => {});
  const onClose = vi.fn();
  render(
    <VaultFolderDialog title="Neuer Ordner" initialName="Kunden" initialIcon={initialIcon} onSubmit={onSubmit} onClose={onClose} />,
  );
  return { onSubmit, onClose };
}

test("shows 16 icon buttons, current one pressed", () => {
  setup("star");
  expect(FOLDER_ICONS).toHaveLength(16);
  expect(screen.getAllByRole("button", { pressed: false })).toHaveLength(15);
  expect(screen.getByRole("button", { name: "Star" })).toHaveAttribute("aria-pressed", "true");
  expect(screen.getByRole("button", { name: "Server" })).toHaveAttribute("aria-pressed", "false");
});

test("submits name and chosen icon", async () => {
  const { onSubmit, onClose } = setup(null);
  await userEvent.click(screen.getByRole("button", { name: "Server" }));
  await userEvent.click(screen.getByRole("button", { name: "OK" }));
  expect(onSubmit).toHaveBeenCalledWith("Kunden", "server");
  expect(onClose).toHaveBeenCalled();
});

test("keeps an unknown initial icon when none is chosen", async () => {
  const { onSubmit } = setup("rack");
  await userEvent.click(screen.getByRole("button", { name: "OK" }));
  expect(onSubmit).toHaveBeenCalledWith("Kunden", "rack");
});

test("choosing the default folder icon submits null", async () => {
  const { onSubmit } = setup("server");
  await userEvent.click(screen.getByRole("button", { name: "Folder" }));
  await userEvent.click(screen.getByRole("button", { name: "OK" }));
  expect(onSubmit).toHaveBeenCalledWith("Kunden", null);
});
