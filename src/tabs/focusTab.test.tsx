import { act, render, screen } from "@testing-library/react";
import Modal from "../components/Modal";
import { useOpenModals } from "../stores/openModals";
import { useTabs } from "../stores/tabs";
import { focusTab } from "./focusTab";

const field = (label: string) => screen.getByLabelText(label);
const focusOn = (label: string) => vi.fn(() => field(label).focus());
/** The focus after a dialog closes is given in a later task. */
const settle = () => act(() => new Promise<void>((done) => setTimeout(done, 5)));

/** Two tabs' keyboard targets, the sidebar's search field and the open dialogs. */
function Window({ dialogs = [] }: { dialogs?: string[] }) {
  return (
    <>
      <input aria-label="tab one" />
      <input aria-label="tab two" />
      <input aria-label="search" />
      {dialogs.map((d) => (
        <Modal key={d} title={`Dialog: ${d}`}>
          <input aria-label={d} autoFocus />
        </Modal>
      ))}
    </>
  );
}

beforeEach(() => {
  useOpenModals.setState({ openModals: 0 });
  useTabs.setState({ tabs: [], activeId: "one" });
});

test("without_a_dialog_the_tab_gets_the_focus_at_once", () => {
  render(<Window />);
  field("search").focus();
  focusTab("one", focusOn("tab one"));
  expect(field("tab one")).toHaveFocus();
});

test("with_a_dialog_the_tab_waits_until_the_last_dialog_is_closed", async () => {
  const { rerender } = render(<Window dialogs={["editor", "credentials"]} />);
  focusTab("one", focusOn("tab one"));
  expect(field("credentials")).toHaveFocus();
  rerender(<Window dialogs={["editor"]} />);
  await settle();
  expect(field("tab one")).not.toHaveFocus();
  rerender(<Window />);
  await settle();
  expect(field("tab one")).toHaveFocus();
});

test("a_dialog_that_replaces_the_last_one_keeps_the_keyboard", async () => {
  const { rerender } = render(<Window dialogs={["first"]} />);
  const focus = focusOn("tab one");
  focusTab("one", focus);
  rerender(<Window dialogs={["second"]} />);
  await settle();
  expect(field("second")).toHaveFocus();
  expect(focus).not.toHaveBeenCalled();
  rerender(<Window />);
  await settle();
  expect(field("tab one")).toHaveFocus();
});

test("a_tab_in_the_background_does_not_get_the_focus_later", async () => {
  const { rerender } = render(<Window dialogs={["editor"]} />);
  const focus = focusOn("tab two");
  focusTab("two", focus);
  rerender(<Window />);
  await settle();
  expect(focus).not.toHaveBeenCalled();
});

test("a_tab_in_the_background_does_not_take_the_place_of_the_waiting_one", async () => {
  const { rerender } = render(<Window dialogs={["editor"]} />);
  focusTab("one", focusOn("tab one"));
  focusTab("two", focusOn("tab two"));
  rerender(<Window />);
  await settle();
  expect(field("tab one")).toHaveFocus();
});

test("a_tab_that_does_not_wait_gets_the_focus_only_at_once", async () => {
  const { rerender } = render(<Window dialogs={["editor"]} />);
  const focus = focusOn("tab one");
  focusTab("one", focus, { wait: false });
  rerender(<Window />);
  await settle();
  expect(focus).not.toHaveBeenCalled();
  focusTab("one", focus, { wait: false });
  expect(field("tab one")).toHaveFocus();
});

test("nothing_is_focused_later_if_the_user_switched_tabs_or_the_focus_is_elsewhere", async () => {
  const { rerender } = render(<Window dialogs={["editor"]} />);
  const focus = focusOn("tab one");
  focusTab("one", focus);
  useTabs.setState({ activeId: "two" });
  rerender(<Window />);
  await settle();
  useTabs.setState({ activeId: "one" });
  rerender(<Window dialogs={["editor"]} />);
  focusTab("one", focus);
  field("search").focus();
  rerender(<Window />);
  await settle();
  // and it is not kept for the next dialog
  field("search").blur();
  rerender(<Window dialogs={["editor"]} />);
  rerender(<Window />);
  await settle();
  expect(focus).not.toHaveBeenCalled();
});
