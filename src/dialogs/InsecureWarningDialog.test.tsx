import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import InsecureWarningDialog from "./InsecureWarningDialog";

test("connect anyway calls onConnect, cancel calls onCancel", async () => {
  const onConnect = vi.fn();
  const onCancel = vi.fn();
  const { unmount } = render(<InsecureWarningDialog target="router:23" onConnect={onConnect} onCancel={onCancel} />);
  expect(screen.getByRole("dialog")).toHaveTextContent("router:23");
  await userEvent.click(screen.getByRole("button", { name: "Connect anyway" }));
  expect(onConnect).toHaveBeenCalledTimes(1);
  unmount();
  render(<InsecureWarningDialog target="router:23" onConnect={onConnect} onCancel={onCancel} />);
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(onCancel).toHaveBeenCalledTimes(1);
});

test("escape cancels and the safe button has the focus", async () => {
  const onCancel = vi.fn();
  render(<InsecureWarningDialog target="h" onConnect={() => {}} onCancel={onCancel} />);
  expect(screen.getByRole("button", { name: "Cancel" })).toHaveFocus();
  await userEvent.keyboard("{Escape}");
  expect(onCancel).toHaveBeenCalled();
});
