import { fileDropTarget } from "./fileDrop";

function stubPoint(el: Element | null) {
  Object.defineProperty(document, "elementFromPoint", { value: vi.fn(() => el), configurable: true, writable: true });
}

afterEach(() => {
  document.body.innerHTML = "";
});

test("returns tab and dir of a visible file tab under the point", () => {
  const tab = document.createElement("div");
  tab.dataset.fileDropTab = "t1";
  tab.dataset.fileDropDir = "/home/u";
  const inner = document.createElement("span");
  tab.appendChild(inner);
  document.body.appendChild(tab);
  stubPoint(inner);
  expect(fileDropTarget(10, 20)).toEqual({ tabId: "t1", dir: "/home/u" });
  expect(document.elementFromPoint).toHaveBeenCalledWith(10, 20);
});

test("returns null outside file tabs", () => {
  stubPoint(document.body);
  expect(fileDropTarget(1, 1)).toBeNull();
  stubPoint(null);
  expect(fileDropTarget(1, 1)).toBeNull();
});

test("a file tab without a directory (not connected) is no target", () => {
  const tab = document.createElement("div");
  tab.dataset.fileDropTab = "t1";
  document.body.appendChild(tab);
  stubPoint(tab);
  expect(fileDropTarget(1, 1)).toBeNull();
});
