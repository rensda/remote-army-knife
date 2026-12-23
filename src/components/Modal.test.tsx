import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { vi } from "vitest";
import Modal from "./Modal";

/** A dialog whose only button has the focus, opened by a key in a field or by a button. */
function Host({ onPress }: { onPress: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <input aria-label="search" onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && setOpen(true)} />
      <button onClick={() => setOpen(true)}>open</button>
      {open && (
        <Modal title="Question">
          <button onClick={onPress} autoFocus>
            answer
          </button>
        </Modal>
      )}
    </>
  );
}

test.each([
  ["Enter in a field", "search", "{Enter}"],
  ["Enter held down in a field", "search", "{Enter>4/}"],
  ["Space held down in a field", "search", "[Space>4/]"],
  ["Enter held down on a button", "open", "{Enter>4/}"],
])("%s opens the dialog and does not answer it", async (_name, from, keys) => {
  const onPress = vi.fn();
  render(<Host onPress={onPress} />);
  (from === "search" ? screen.getByLabelText(from) : screen.getByRole("button", { name: from })).focus();
  await userEvent.keyboard(keys);
  expect(screen.getByRole("button", { name: "answer" })).toHaveFocus();
  expect(onPress).not.toHaveBeenCalled();
  // A press of its own counts.
  await userEvent.keyboard("{Enter}");
  expect(onPress).toHaveBeenCalledTimes(1);
  await userEvent.keyboard("[Space]");
  expect(onPress).toHaveBeenCalledTimes(2);
});

test("Enter or Space held down on a button of the dialog presses it once", async () => {
  const onPress = vi.fn();
  render(
    <Modal title="Busy">
      <button onClick={onPress} autoFocus>
        try again
      </button>
    </Modal>,
  );
  await userEvent.keyboard("{Enter>4/}");
  expect(onPress).toHaveBeenCalledTimes(1);
  await userEvent.keyboard("[Space>4/]");
  expect(onPress).toHaveBeenCalledTimes(2);
});

test("Enter held down in a form does not answer the question that takes its place", async () => {
  const onPress = vi.fn();
  function Steps() {
    const [asks, setAsks] = useState(false);
    return (
      <Modal title="Restore">
        {asks ? (
          <button key="yes" onClick={onPress} autoFocus>
            yes
          </button>
        ) : (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setAsks(true);
            }}
          >
            <input aria-label="password" autoFocus />
            <button type="submit">next</button>
          </form>
        )}
      </Modal>
    );
  }
  render(<Steps />);
  await userEvent.keyboard("pw{Enter>4/}");
  expect(screen.getByRole("button", { name: "yes" })).toHaveFocus();
  expect(onPress).not.toHaveBeenCalled();
});

test("blanks and Enter held down in a field of the dialog are typed", async () => {
  render(
    <Modal title="Notes">
      <textarea aria-label="notes" autoFocus />
    </Modal>,
  );
  await userEvent.keyboard("a[Space>3/]b{Enter>2/}c");
  expect(screen.getByLabelText("notes")).toHaveValue("a   b\n\nc");
});
