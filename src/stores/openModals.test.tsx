import { act, cleanup, render } from "@testing-library/react";
import { StrictMode, useLayoutEffect, useState } from "react";
import { afterEach, expect, test } from "vitest";
import Modal from "../components/Modal";
import { PaneActive } from "../lib/paneActive";
import { useOpenModals } from "./openModals";

afterEach(() => {
  cleanup();
  useOpenModals.setState({ openModals: 0 });
});

const count = () => useOpenModals.getState().openModals;

test("a_modal_counts_while_mounted_and_not_twice_under_StrictMode", () => {
  const { unmount } = render(
    <StrictMode>
      <Modal title="A">x</Modal>
      <Modal title="B">y</Modal>
    </StrictMode>,
  );
  expect(count()).toBe(2);
  unmount();
  expect(count()).toBe(0);
});

test("a_modal_in_a_hidden_pane_does_not_count_and_counts_when_the_pane_becomes_active", () => {
  function Host() {
    const [on, setOn] = useState(false);
    return (
      <>
        <button onClick={() => setOn(true)}>show</button>
        <PaneActive.Provider value={on}>
          <Modal title="Tab dialog">x</Modal>
        </PaneActive.Provider>
      </>
    );
  }
  const { getByText } = render(
    <StrictMode>
      <Host />
    </StrictMode>,
  );
  expect(count()).toBe(0);
  act(() => getByText("show").click());
  expect(count()).toBe(1);
});

// The dialog's field has the focus from the same moment on: a tab must not take it in between.
test("a_modal_counts_before_the_browser_gets_to_do_anything_else", () => {
  let counted = -1;
  function Host() {
    useLayoutEffect(() => {
      counted = count();
    }, []);
    return <Modal title="A">x</Modal>;
  }
  render(<Host />);
  expect(counted).toBe(1);
});
