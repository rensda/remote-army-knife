import { render } from "@testing-library/react";
import { FOLDER_COLOR_KEYS, FOLDER_ICON_KEYS, FolderIcon } from "./folderIcons";

test("the ten icon keys and eight colour keys are the agreed ones", () => {
  expect([...FOLDER_ICON_KEYS]).toEqual([
    "folder",
    "company",
    "site",
    "datacenter",
    "cloud",
    "network",
    "customer",
    "lab",
    "security",
    "home",
  ]);
  expect([...FOLDER_COLOR_KEYS]).toEqual(["red", "orange", "yellow", "green", "teal", "blue", "purple", "gray"]);
});

test("every icon key draws its own SVG", () => {
  const shapes = FOLDER_ICON_KEYS.map((k) => {
    const { container, unmount } = render(<FolderIcon icon={k} />);
    const html = container.querySelector("svg")?.innerHTML ?? "";
    unmount();
    return html;
  });
  expect(shapes.every((s) => s.length > 0)).toBe(true);
  expect(new Set(shapes).size).toBe(10);
});
