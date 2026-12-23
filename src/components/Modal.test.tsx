import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { vi } from "vitest";
import { PaneActive } from "../lib/paneActive";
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

test("a blank typed by way of an input method is not lost", () => {
  render(
    <Modal title="Name">
      <input aria-label="name" autoFocus />
    </Modal>,
  );
  const field = screen.getByLabelText("name");
  // Such a key says "Process", the character it leads to is a blank. `false` would be: not typed.
  fireEvent.keyDown(field, { key: "Process", keyCode: 229 });
  expect(fireEvent.keyPress(field, { key: " ", charCode: 32 })).toBe(true);
});

/** Stands for a terminal: it keeps every key for itself. */
const Terminal = () => <textarea aria-label="terminal" onKeyDown={(e) => (e.preventDefault(), e.stopPropagation())} />;

test("a dialog without a field that takes the focus is reached and closed without a mouse", async () => {
  const onClose = vi.fn();
  const App = ({ open }: { open: boolean }) => (
    <>
      <Terminal />
      {open && (
        <Modal title="Ports" onClose={onClose}>
          <button disabled>first</button>
          <button>second</button>
          <button tabIndex={-1}>not by Tab</button>
          <button>third</button>
        </Modal>
      )}
    </>
  );
  const { rerender } = render(<App open={false} />);
  screen.getByLabelText("terminal").focus();
  rerender(<App open />);
  expect(screen.getByRole("dialog")).toHaveFocus();
  const user = userEvent.setup();
  const tab = async (shift: boolean) => {
    await user.tab({ shift });
    return document.activeElement!.textContent;
  };
  // Round and round, without the buttons that Tab leaves out.
  expect([await tab(false), await tab(false), await tab(false)]).toEqual(["second", "third", "second"]);
  expect([await tab(true), await tab(true), await tab(true)]).toEqual(["third", "second", "third"]);
  await user.keyboard("{Escape}");
  expect(onClose).toHaveBeenCalledTimes(1);
});

test("Escape closes the dialog on top, and the one below it has the focus again", async () => {
  const closed: string[] = [];
  function Editor() {
    const [open, setOpen] = useState(false);
    return (
      <Modal title="Editor" onClose={() => closed.push("editor")}>
        <button onClick={() => setOpen(true)} autoFocus>
          manage
        </button>
        {open && (
          <Modal title="Credentials" onClose={() => (closed.push("credentials"), setOpen(false))}>
            <button>new</button>
          </Modal>
        )}
      </Modal>
    );
  }
  render(<Editor />);
  await userEvent.click(screen.getByText("manage"));
  expect(screen.getByRole("dialog", { name: "Credentials" })).toHaveFocus();
  await userEvent.keyboard("{Escape>3/}");
  expect(closed).toEqual(["credentials"]);
  expect(screen.getByRole("dialog", { name: "Editor" })).toHaveFocus();
  await userEvent.keyboard("{Escape}");
  expect(closed).toEqual(["credentials", "editor"]);
});

test("Escape closes only the dialog on top also when nothing has the focus any more", async () => {
  const closed: string[] = [];
  function Top() {
    const [asks, setAsks] = useState(true);
    return (
      <Modal title="Settings" onClose={() => closed.push("settings")}>
        {asks && <button onClick={() => setAsks(false)}>remove</button>}
      </Modal>
    );
  }
  render(
    <>
      <Modal title="Question of the tab" onClose={() => closed.push("question")}>
        text
      </Modal>
      <Top />
      <div hidden>
        <PaneActive.Provider value={false}>
          <Modal title="Question of another tab" onClose={() => closed.push("hidden")}>
            text
          </Modal>
        </PaneActive.Provider>
      </div>
    </>,
  );
  await userEvent.click(screen.getByText("remove"));
  expect(document.body).toHaveFocus();
  await userEvent.keyboard("{Escape}");
  expect(closed).toEqual(["settings"]);
});

test("the focus stays in the dialog while all its buttons are disabled, and when the user clicks beside it", async () => {
  const page = (busy: boolean) => (
    <>
      <Terminal />
      <Modal title="Export">
        <button disabled={busy}>Export</button>
      </Modal>
    </>
  );
  const { rerender } = render(page(true));
  const user = userEvent.setup();
  for (const shift of [false, false, true, true]) {
    await user.tab({ shift });
    expect(screen.getByRole("dialog")).toHaveFocus();
  }
  rerender(page(false));
  await user.tab();
  await user.click(document.querySelector(".modal-backdrop")!);
  expect(screen.getByText("Export", { selector: "button" })).toHaveFocus();
});

test("a dialog that opens below another one leaves the keyboard to it", () => {
  const App = ({ question }: { question: boolean }) => (
    <>
      {question && <Modal title="Question of a tab">text</Modal>}
      <Modal title="Settings">
        <input aria-label="language" autoFocus />
      </Modal>
    </>
  );
  const { rerender } = render(<App question={false} />);
  rerender(<App question />);
  expect(screen.getByLabelText("language")).toHaveFocus();
  rerender(<App question={false} />);
  expect(screen.getByLabelText("language")).toHaveFocus();
});

test("Escape that only ends a word of an input method does not close the dialog", () => {
  const onClose = vi.fn();
  render(
    <Modal title="Name" onClose={onClose}>
      <input aria-label="name" autoFocus />
    </Modal>,
  );
  fireEvent.keyDown(screen.getByLabelText("name"), { key: "Escape", isComposing: true });
  fireEvent.keyDown(screen.getByLabelText("name"), { key: "Escape", keyCode: 229 });
  expect(onClose).not.toHaveBeenCalled();
});

test("a dialog in a hidden tab has no focus and is not closed by Escape elsewhere, until its tab is shown", async () => {
  const onClose = vi.fn();
  const App = ({ shown }: { shown: boolean }) => (
    <PaneActive.Provider value={shown}>
      <Modal title="Question of a tab" onClose={onClose}>
        text
      </Modal>
    </PaneActive.Provider>
  );
  const { rerender } = render(<App shown={false} />);
  expect(document.body).toHaveFocus();
  await userEvent.keyboard("{Escape}");
  expect(onClose).not.toHaveBeenCalled();
  rerender(<App shown />);
  expect(screen.getByRole("dialog")).toHaveFocus();
  await userEvent.keyboard("{Escape}");
  expect(onClose).toHaveBeenCalledTimes(1);
});

test("a_terminal_that_had_the_focus_gets_it_back_but_a_desktop_does_not", () => {
  // The menu of macOS does not take the focus. A desktop would offer the clipboard with it.
  const page = (open: boolean, second = false) => (
    <>
      <textarea aria-label="terminal" />
      <div role="application" tabIndex={0} />
      {open && (
        <Modal title="Settings">
          <button>Close</button>
          {second && <Modal title="Question">{null}</Modal>}
        </Modal>
      )}
    </>
  );
  const { rerender } = render(page(false));
  const terminal = screen.getByLabelText("terminal");
  terminal.focus();
  rerender(page(true));
  expect(screen.getByRole("dialog")).toHaveFocus();
  rerender(page(true, true));
  rerender(page(true));
  screen.getByText("Close").focus();
  rerender(page(false));
  expect(terminal).toHaveFocus();

  screen.getByRole("application").focus();
  rerender(page(true));
  rerender(page(false));
  expect(document.body).toHaveFocus();
});

test("a_key_held_down_to_close_the_dialog_does_not_type_into_the_terminal_behind_it", async () => {
  const typed: string[] = [];
  const App = () => {
    const [open, setOpen] = useState(false);
    return (
      <>
        <textarea aria-label="terminal" onKeyDown={(e) => typed.push(e.key)} onKeyPress={(e) => typed.push(e.key)} />
        <div data-testid="menu" onClick={() => setOpen(true)} />
        {open && (
          <Modal title="Settings" onClose={() => setOpen(false)}>
            <button onClick={() => setOpen(false)}>Close</button>
          </Modal>
        )}
      </>
    );
  };
  render(<App />);
  const terminal = screen.getByLabelText("terminal");
  for (const keys of ["{Escape>4/}", "{Tab}{Enter>4/}"]) {
    terminal.focus();
    fireEvent.click(screen.getByTestId("menu"));
    expect(screen.getByRole("dialog")).toHaveFocus();
    await userEvent.keyboard(keys);
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(terminal).toHaveFocus();
    expect(typed).toEqual([]);
  }
  await userEvent.keyboard("a");
  expect(typed).toEqual(["a", "a"]);
});
