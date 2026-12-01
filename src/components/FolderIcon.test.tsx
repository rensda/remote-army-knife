import { render } from "@testing-library/react";
import { FOLDER_ICONS, FolderIcon } from "./FolderIcon";

test("there are 16 icon keys in the agreed order", () => {
  expect(FOLDER_ICONS).toEqual([
    "folder", "server", "network", "database", "cloud", "building", "home", "lab",
    "shield", "star", "customer", "printer", "camera", "phone", "wifi", "tools",
  ]);
});

test("every key renders its own svg", () => {
  for (const key of FOLDER_ICONS) {
    const { container, unmount } = render(<FolderIcon icon={key} />);
    expect(container.querySelector(`svg[data-icon="${key}"]`)).not.toBeNull();
    unmount();
  }
});

test("unknown key and null fall back to folder", () => {
  expect(render(<FolderIcon icon="rack" />).container.querySelector("svg")).toHaveAttribute("data-icon", "folder");
  expect(render(<FolderIcon icon={null} />).container.querySelector("svg")).toHaveAttribute("data-icon", "folder");
});

test("prototype keys fall back to folder", () => {
  for (const key of ["constructor", "toString", "__proto__", "hasOwnProperty"]) {
    expect(render(<FolderIcon icon={key} />).container.querySelector("svg")).toHaveAttribute("data-icon", "folder");
  }
});
